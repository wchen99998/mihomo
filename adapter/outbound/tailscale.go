//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/iface"
	"github.com/metacubex/mihomo/component/iface/anet"
	"github.com/metacubex/mihomo/component/proxydialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"

	ts "github.com/metacubex/tailscale"
	"github.com/metacubex/tailscale/envknob"
	_ "github.com/metacubex/tailscale/feature/derpwebsocket"
	_ "github.com/metacubex/tailscale/feature/identityfederation"
	_ "github.com/metacubex/tailscale/feature/relayserver"
	"github.com/metacubex/tailscale/hostinfo"
	"github.com/metacubex/tailscale/ipn"
	"github.com/metacubex/tailscale/ipn/ipnstate"
	"github.com/metacubex/tailscale/ipn/store/mem"
	"github.com/metacubex/tailscale/net/netmon"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsnet"
	"github.com/metacubex/tailscale/wgengine/netstack"
	D "github.com/miekg/dns"
	"github.com/samber/lo"
)

const (
	tailscaleDefaultStateDir       = "tailscale"
	tailscaleStartRetryCooldown    = 500 * time.Millisecond
	tailscaleResetDebounce         = 350 * time.Millisecond
	tailscaleHealthCheckPeriod     = 15 * time.Second
	tailscaleShortWakeMin          = 30 * time.Second
	tailscaleLongWakeThreshold     = 10 * time.Minute
	tailscaleExitNodeRetryDelay    = 2 * time.Second
	tailscaleWatcherMinBackoff     = 200 * time.Millisecond
	tailscaleWatcherMaxBackoff     = 5 * time.Second
	tailscaleWatcherHealthyWindow  = 10 * time.Second
	tailscaleDualStackFallbackWait = 300 * time.Millisecond
)

var (
	errTailscaleClosed           = errors.New("tailscale outbound closed")
	errTailscaleRetired          = errors.New("tailscale outbound deactivated")
	errTailscaleUnactivated      = errors.New("tailscale provider outbound not yet activated")
	errTailscaleDialerProxyCycle = errors.New("tailscale dialer-proxy cycle detected")
)

type tailscaleCycleCtxKey struct{}

func withTailscaleVisited(ctx context.Context, t *Tailscale) context.Context {
	visited, _ := ctx.Value(tailscaleCycleCtxKey{}).([]*Tailscale)
	next := make([]*Tailscale, len(visited)+1)
	copy(next, visited)
	next[len(visited)] = t
	return context.WithValue(ctx, tailscaleCycleCtxKey{}, next)
}

func hasTailscaleVisited(ctx context.Context, t *Tailscale) bool {
	visited, _ := ctx.Value(tailscaleCycleCtxKey{}).([]*Tailscale)
	for _, v := range visited {
		if v == t {
			return true
		}
	}
	return false
}

type stateDirSlot struct {
	mu    sync.Mutex
	owner *Tailscale
}

var (
	activeTailscaleMu           sync.Mutex
	activeTailscales            = map[*Tailscale]struct{}{}
	activeTailscaleShuttingDown bool

	stateLeaseMapMu sync.Mutex
	stateLeaseSlots = map[string]*stateDirSlot{}
)

func registerActiveTailscale(t *Tailscale) bool {
	activeTailscaleMu.Lock()
	defer activeTailscaleMu.Unlock()
	if activeTailscaleShuttingDown {
		return false
	}
	activeTailscales[t] = struct{}{}
	return true
}

func unregisterActiveTailscale(t *Tailscale) {
	activeTailscaleMu.Lock()
	delete(activeTailscales, t)
	activeTailscaleMu.Unlock()
}

func snapshotActiveTailscales() []*Tailscale {
	activeTailscaleMu.Lock()
	defer activeTailscaleMu.Unlock()
	list := make([]*Tailscale, 0, len(activeTailscales))
	for t := range activeTailscales {
		list = append(list, t)
	}
	return list
}

// CloseActiveTailscale closes all currently active Tailscale outbounds cleanly.
func CloseActiveTailscale() {
	list := snapshotActiveTailscales()
	var wg sync.WaitGroup
	for _, t := range list {
		wg.Add(1)
		go func(tsOut *Tailscale) {
			defer wg.Done()
			_ = tsOut.Close()
		}(t)
	}
	wg.Wait()
}

// ShutdownTailscale rejects future Tailscale activations and closes all active
// Tailscale outbounds cleanly during core shutdown.
func ShutdownTailscale() {
	activeTailscaleMu.Lock()
	activeTailscaleShuttingDown = true
	list := make([]*Tailscale, 0, len(activeTailscales))
	for t := range activeTailscales {
		list = append(list, t)
	}
	activeTailscaleMu.Unlock()

	var wg sync.WaitGroup
	for _, t := range list {
		wg.Add(1)
		go func(tsOut *Tailscale) {
			defer wg.Done()
			_ = tsOut.Close()
		}(t)
	}
	wg.Wait()
}

// NotifyTailscaleProxySwitch notifies active Tailscale outbounds whose
// dialer-proxy may be affected by a Selector/group switch.
func NotifyTailscaleProxySwitch(groupName string) {
	if groupName == "" {
		return
	}
	for _, t := range snapshotActiveTailscales() {
		if t.usesDialerProxyGroup(groupName) {
			t.ResetNetwork("dialer-proxy-switched:" + groupName)
		}
	}
}

func notifyAllTailscaleNetworkChange(reason string) {
	for _, t := range snapshotActiveTailscales() {
		t.ResetNetwork(reason)
	}
}

// ValidateActiveTailscaleStateDirs validates that incoming provider proxies
// neither collide internally nor collide on canonical state-dir with any
// currently active Tailscale outbound outside oldProxies (the provider's own
// previous generation).
func ValidateActiveTailscaleStateDirs(newProxies, oldProxies []C.Proxy) error {
	tailscaleCommitMu.Lock()
	defer tailscaleCommitMu.Unlock()
	return validateActiveTailscaleStateDirsLocked(newProxies, oldProxies)
}

func validateActiveTailscaleStateDirsLocked(newProxies, oldProxies []C.Proxy) error {
	if err := ValidateTailscaleStateDirs(nil, newProxies); err != nil {
		return err
	}
	oldSet := make(map[*Tailscale]struct{}, len(oldProxies))
	for _, p := range oldProxies {
		if lp, ok := unwrapLifecycleProxy(p); ok {
			if tsOut, ok := lp.(*Tailscale); ok {
				oldSet[tsOut] = struct{}{}
			}
		}
	}
	activeOwners := make(map[string]string)
	for _, tsOut := range snapshotActiveTailscales() {
		if _, isOwnOld := oldSet[tsOut]; isOwnOld {
			continue
		}
		if key := tsOut.StateDirKey(); key != "" {
			activeOwners[key] = tsOut.Name()
		}
	}
	for _, p := range newProxies {
		lp, ok := unwrapLifecycleProxy(p)
		if !ok {
			continue
		}
		key := lp.StateDirKey()
		if key == "" {
			continue
		}
		if owner, exists := activeOwners[key]; exists {
			label := p.Name()
			if pn := p.ProxyInfo().ProviderName; pn != "" {
				label = pn + "/" + label
			}
			return fmt.Errorf("tailscale proxy [%s] collides with active tailscale [%s] on state-dir %q; configure distinct state-dir values or mem-store", label, owner, key)
		}
	}
	return nil
}

// CommitProxyList atomically validates canonical state-dir uniqueness against
// all committed active Tailscale outbounds (excluding oldProxies) and activates
// newProxies while deactivating replaced oldProxies under tailscaleCommitMu.
// On validation failure, only uncommitted incoming instances (not in oldProxies
// or the active registry) are retired, leaving existing owners untouched.
func CommitProxyList(newProxies, oldProxies []C.Proxy) error {
	tailscaleCommitMu.Lock()
	defer tailscaleCommitMu.Unlock()

	if len(newProxies) > 0 {
		if err := validateActiveTailscaleStateDirsLocked(newProxies, oldProxies); err != nil {
			keep := make(map[lifecycleProxy]struct{}, len(oldProxies))
			for _, p := range oldProxies {
				if lp, ok := unwrapLifecycleProxy(p); ok {
					keep[lp] = struct{}{}
				}
			}
			for _, active := range snapshotActiveTailscales() {
				keep[active] = struct{}{}
			}
			for _, p := range newProxies {
				if lp, ok := unwrapLifecycleProxy(p); ok {
					if _, preserve := keep[lp]; !preserve {
						lp.Deactivate()
					}
				}
			}
			return err
		}
	}
	activateProxyListLocked(newProxies, oldProxies)
	return nil
}

func canonicalStateDirKey(dir string) string {
	if dir == "" {
		return ""
	}
	clean := filepath.Clean(dir)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	cur := clean
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func getStateDirSlot(key string) *stateDirSlot {
	stateLeaseMapMu.Lock()
	slot, ok := stateLeaseSlots[key]
	if !ok {
		slot = &stateDirSlot{}
		stateLeaseSlots[key] = slot
	}
	stateLeaseMapMu.Unlock()
	return slot
}

// acquireStateLease serializes ownership handoffs per canonical state-dir key.
// It waits for any previous owner's startup and shutdown to fully complete
// before granting ownership, and refuses acquisition if owner was closed or
// retired while waiting.
func acquireStateLease(key string, owner *Tailscale, gen uint64) bool {
	if key == "" {
		return owner.canOwnStateDir(gen)
	}
	slot := getStateDirSlot(key)
	slot.mu.Lock()
	defer slot.mu.Unlock()

	if !owner.canOwnStateDir(gen) {
		return false
	}
	prev := slot.owner
	if prev != nil && prev != owner {
		log.Infoln("[Tailscale](%s) handing off state-dir %q from previous instance", owner.Name(), key)
		// Detach prev from slot before tearing it down so prev's teardown
		// completes without re-acquiring slot.mu.
		slot.owner = nil
		prev.closeForHandoff()
	}
	if !owner.canOwnStateDir(gen) {
		return false
	}
	slot.owner = owner
	return true
}

func releaseStateLease(key string, owner *Tailscale) {
	if key == "" {
		return
	}
	slot := getStateDirSlot(key)
	slot.mu.Lock()
	if slot.owner == owner {
		slot.owner = nil
	}
	slot.mu.Unlock()
}

type Tailscale struct {
	*Base
	option      TailscaleOption
	useMemStore bool
	stateDirKey string
	dnsResolver *dns.Resolver
	ctx         context.Context
	cancel      context.CancelFunc

	mu             sync.Mutex
	closed         bool
	retired        bool
	activated      bool
	starting       bool
	startDone      chan struct{}
	gen            uint64
	server         *tsnet.Server
	netStack       *netstack.Impl
	ready          bool
	readyCh        chan struct{}
	lastErr        error
	lastFailAt     time.Time
	watchCancel    context.CancelFunc
	dnsUnregister  func()
	resetTimer     *time.Timer
	resetPending   bool
	resetRunning   bool
	resetReason    string
	exitNodeTarget string

	teardownOnce sync.Once
	teardownDone chan struct{}
	closeErr     error

	netGen         atomic.Uint64
	bootstrapping  atomic.Int32
	sysConnMu      sync.Mutex
	nextSysConnID  uint64
	activeSysConns map[uint64]net.Conn
}

var _ lifecycleProxy = (*Tailscale)(nil)

func init() {
	hostinfo.RegisterHostinfoNewHook(func(hi *tailcfg.Hostinfo) {
		versionDotTxt := strings.TrimSpace(ts.VersionDotTxt)
		hi.IPNVersion = fmt.Sprintf("%s-%s-%s", versionDotTxt, C.MihomoName, C.Version)
	})
	envknob.SetNoLogsNoSupport()
	iface.RegisterNetworkChangeCallback(func(defaultInterface string, reason string) {
		if defaultInterface != "" {
			updateTailscaleDefaultRouteInterface(defaultInterface)
		} else {
			netmon.ClearLastKnownDefaultRouteInterface()
		}
		notifyAllTailscaleNetworkChange(reason)
	})
	if runtime.GOOS == "android" { // Android SDK 30 no longer permits Go's net.Interfaces to work (Issue 2293)
		netmon.RegisterInterfaceGetter(func() (nif []netmon.Interface, err error) {
			if log.IsDebugEnabled() {
				log.Debugln("[Tailscale] InterfaceGetter: start, IsForceAnet: %v", anet.IsForceAnet())
			}
			ifaces, err := anet.Interfaces()
			if err != nil {
				log.Warnln("[Tailscale] anet.Interfaces failed: %v", err)
				return nil, err
			}
			for _, iff := range ifaces {
				addrs, err := anet.InterfaceAddrsByInterface(&iff)
				if err != nil {
					log.Warnln("[Tailscale] anet.InterfaceAddrsByInterface(%v) failed: %v", iff.Name, err)
					continue
				}
				nif = append(nif, netmon.Interface{
					Interface: &net.Interface{
						Index:        iff.Index,
						MTU:          iff.MTU,
						Name:         iff.Name,
						HardwareAddr: iff.HardwareAddr,
						Flags:        iff.Flags,
					},
					AltAddrs: addrs,
				})
			}

			if log.IsDebugEnabled() {
				log.Debugln("[Tailscale] InterfaceGetter: %v", lo.Map(nif, func(item netmon.Interface, index int) string {
					var addrs any
					addrs, err := item.Addrs()
					if err != nil {
						addrs = err
					}
					return fmt.Sprintf("{Name: %s, Addrs: %v, IsUp: %v, IsLoopback: %v}", item.Name, addrs, item.IsUp(), item.IsLoopback())
				}))
			}
			return
		})
	}
}

func validateSafeFilePath(raw string) (string, error) {
	resolved := C.Path.Resolve(raw)
	if !C.Path.IsSafePath(resolved) {
		return "", C.Path.ErrNotSafePath(resolved)
	}
	canonical := canonicalStateDirKey(resolved)
	if canonical == "" || !C.Path.IsSafePath(canonical) {
		return "", C.Path.ErrNotSafePath(resolved)
	}
	return canonical, nil
}

func validateTailscaleSecretRef(fieldName, val string, fromProvider bool) error {
	if !strings.HasPrefix(val, "file:") {
		return nil
	}
	if fromProvider {
		return fmt.Errorf("invalid %s: credential file references are not permitted in proxy providers", fieldName)
	}
	path := strings.TrimSpace(strings.TrimPrefix(val, "file:"))
	if path == "" {
		return fmt.Errorf("invalid %s: empty file path", fieldName)
	}
	if _, err := validateSafeFilePath(path); err != nil {
		return err
	}
	return nil
}

func readSafeTailscaleFile(rawPath string) (string, error) {
	safePath, err := validateSafeFilePath(rawPath)
	if err != nil {
		return "", err
	}
	// Open strictly through os.OpenRoot against configured safe roots (homeDir
	// + SAFE_PATHS) so symlink swaps cannot escape allowed directories.
	for _, safeRoot := range C.Path.SafePaths() {
		rootCanonical := canonicalStateDirKey(safeRoot)
		if rootCanonical == "" {
			continue
		}
		rel, relErr := filepath.Rel(rootCanonical, safePath)
		if relErr != nil || !filepath.IsLocal(rel) {
			continue
		}
		root, openErr := os.OpenRoot(rootCanonical)
		if openErr != nil {
			return "", openErr
		}
		data, readErr := root.ReadFile(rel)
		_ = root.Close()
		if readErr != nil {
			return "", readErr
		}
		return strings.TrimSpace(string(data)), nil
	}
	// Fail closed whenever safe-path enforcement is enabled; only allow direct
	// os.ReadFile if unsafe paths are explicitly permitted by the user/platform.
	if !C.Path.IsSafePath(filepath.Join(string(filepath.Separator), "__mihomo_safe_path_probe__")) {
		return "", C.Path.ErrNotSafePath(rawPath)
	}
	data, err := os.ReadFile(safePath)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func loadTailscaleSecret(val string) (string, error) {
	if !strings.HasPrefix(val, "file:") {
		return val, nil
	}
	return readSafeTailscaleFile(strings.TrimSpace(strings.TrimPrefix(val, "file:")))
}

func isAutoAnyExitNode(target string) bool {
	autoExitNode, ok := ipn.ParseAutoExitNodeString(target)
	return ok && autoExitNode == ipn.AnyExitNode
}

func validateTailscaleOption(option *TailscaleOption) (useMemStore bool, stateDirKey string, err error) {
	if option.ListenPort < 0 || option.ListenPort > 65535 {
		return false, "", fmt.Errorf("invalid listen-port %d: must be between 0 and 65535", option.ListenPort)
	}
	if option.RelayServerPort != nil && (*option.RelayServerPort < 0 || *option.RelayServerPort > 65535) {
		return false, "", fmt.Errorf("invalid relay-server-port %d: must be between 0 and 65535", *option.RelayServerPort)
	}
	for _, ep := range option.RelayServerStaticEndpoints {
		if _, parseErr := netip.ParseAddrPort(ep); parseErr != nil {
			return false, "", fmt.Errorf("invalid relay-server-static-endpoints %q: %w", ep, parseErr)
		}
	}
	for _, tag := range option.AdvertiseTags {
		if err := tailcfg.CheckTag(tag); err != nil {
			return false, "", fmt.Errorf("invalid advertise-tags %q: %w", tag, err)
		}
	}
	if strings.HasPrefix(option.ExitNode, "auto:") && !isAutoAnyExitNode(option.ExitNode) {
		return false, "", fmt.Errorf("unsupported auto exit-node %q: only \"auto:any\" is supported", option.ExitNode)
	}
	if _, err := buildTailscaleMaskedPrefs(*option); err != nil {
		return false, "", err
	}

	fromProvider := option.FromProvider || option.ProviderName != ""
	// Validate credential sources & exclusivity.
	if option.AuthKey != "" && option.AuthKeyFile != "" {
		return false, "", errors.New("auth-key and auth-key-file cannot both be set")
	}
	if option.AuthKeyFile != "" {
		if fromProvider {
			return false, "", errors.New("auth-key-file is not permitted in proxy providers")
		}
		safePath, pathErr := validateSafeFilePath(option.AuthKeyFile)
		if pathErr != nil {
			return false, "", pathErr
		}
		option.AuthKeyFile = safePath
	}
	if err := validateTailscaleSecretRef("auth-key", option.AuthKey, fromProvider); err != nil {
		return false, "", err
	}
	if err := validateTailscaleSecretRef("client-secret", option.ClientSecret, fromProvider); err != nil {
		return false, "", err
	}
	if err := validateTailscaleSecretRef("id-token", option.IDToken, fromProvider); err != nil {
		return false, "", err
	}

	hasAuthKey := option.AuthKey != "" || option.AuthKeyFile != ""
	hasOAuth := option.ClientSecret != ""
	hasWIF := option.ClientID != "" || option.IDToken != "" || option.Audience != ""
	credModes := 0
	if hasAuthKey {
		credModes++
	}
	if hasOAuth {
		credModes++
	}
	if hasWIF {
		credModes++
	}
	if credModes > 1 {
		return false, "", errors.New("auth-key/auth-key-file, client-secret, and workload identity (client-id/id-token/audience) are mutually exclusive")
	}
	if hasWIF {
		if option.ClientID == "" {
			return false, "", errors.New("client-id is required when id-token or audience is set")
		}
		if option.IDToken != "" && option.Audience != "" {
			return false, "", errors.New("id-token and audience cannot both be set")
		}
		if option.IDToken == "" && option.Audience == "" {
			return false, "", errors.New("either id-token or audience must be set when client-id is configured")
		}
		if len(option.AdvertiseTags) == 0 {
			return false, "", errors.New("advertise-tags is required when using workload identity federation")
		}
	}
	if hasOAuth && len(option.AdvertiseTags) == 0 {
		return false, "", errors.New("advertise-tags is required when using OAuth client-secret")
	}
	if strings.HasPrefix(option.AuthKey, "tskey-client-") && len(option.AdvertiseTags) == 0 {
		return false, "", errors.New("advertise-tags is required when using an OAuth client secret in auth-key")
	}

	// Validate mem-store and state-dir isolation.
	if option.MemStore != nil && *option.MemStore && !option.Ephemeral {
		return false, "", errors.New("mem-store requires ephemeral: true")
	}
	useMemStore = (option.MemStore != nil && *option.MemStore) || (option.MemStore == nil && option.Ephemeral && option.StateDir == "")
	if useMemStore {
		option.StateDir = ""
		return true, "", nil
	}

	if option.StateDir == "" {
		isolated := filepath.Join(tailscaleDefaultStateDir, tailscaleDefaultStateSlug(option.ProviderName, option.Name))
		legacyDir := C.Path.Resolve(tailscaleDefaultStateDir)
		isolatedDir := C.Path.Resolve(isolated)
		if option.ProviderName == "" &&
			fileExists(filepath.Join(legacyDir, "tailscaled.state")) &&
			!fileExists(filepath.Join(isolatedDir, "tailscaled.state")) {
			option.StateDir = tailscaleDefaultStateDir
		} else {
			option.StateDir = isolated
		}
	}
	safeStateDir, pathErr := validateSafeFilePath(option.StateDir)
	if pathErr != nil {
		return false, "", pathErr
	}
	option.StateDir = safeStateDir
	return false, safeStateDir, nil
}

func tailscaleDefaultStateSlug(providerName, name string) string {
	sum := sha256.Sum256([]byte(providerName + "\x00" + name))
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
			if b.Len() >= 24 {
				break
			}
		}
	}
	prefix := b.String()
	if prefix == "" {
		prefix = "node"
	}
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(sum[:6]))
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

func NewTailscale(option TailscaleOption) (*Tailscale, error) {
	useMemStore, stateDirKey, err := validateTailscaleOption(&option)
	if err != nil {
		return nil, err
	}

	addr := option.ControlURL
	if addr == "" {
		addr = "tailscale"
	}
	ctx, cancel := context.WithCancel(context.Background())
	outbound := &Tailscale{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.Tailscale,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option:         option,
		useMemStore:    useMemStore,
		stateDirKey:    stateDirKey,
		ctx:            ctx,
		cancel:         cancel,
		readyCh:        make(chan struct{}),
		teardownDone:   make(chan struct{}),
		exitNodeTarget: option.ExitNode,
		activeSysConns: make(map[uint64]net.Conn),
	}

	// Use untracked proxy dialer (statistic=false) for infrastructure sockets so
	// DELETE /connections does not tear down magicsock/DERP/control sockets.
	// Direct dials use our Tailscale-excluding bootstrap resolver so hostname-based
	// control/OAuth/WIF dials never recurse through ts://.
	if option.DialerForAPI != nil {
		outbound.dialer = option.DialerForAPI
	} else if option.DialerProxy != "" {
		outbound.dialer = proxydialer.NewByNameWithStatistic(option.DialerProxy, option.NewTunnel(), false)
	} else {
		opts := append(outbound.DialOptions(), dialer.WithResolver(tailscaleBootstrapResolver{t: outbound}))
		outbound.dialer = dialer.NewDialer(opts...)
	}

	dnsTransport := tailscaleDNSTransport{tailscale: outbound}
	outbound.dnsResolver = dns.NewResolverFromClient(dnsTransport)
	return outbound, nil
}

// StateDirKey implements lifecycleProxy.
func (t *Tailscale) StateDirKey() string {
	return t.stateDirKey
}

// Activate commits this Tailscale outbound into global DNS & network-change
// registries. Called only after config/provider commitment (never in constructor).
func (t *Tailscale) Activate() {
	t.mu.Lock()
	if t.closed || t.retired || t.activated {
		t.mu.Unlock()
		return
	}
	if !registerActiveTailscale(t) {
		t.retired = true
		t.mu.Unlock()
		return
	}
	t.activated = true
	t.dnsUnregister = dns.RegisterTailscaleDnsClient(t.Name(), tailscaleDNSTransport{tailscale: t})
	eager := t.option.EagerStart
	t.mu.Unlock()

	if eager {
		go func() {
			_, _, _ = t.ensureRunning(t.ctx)
		}()
	}
}

// Deactivate retires this outbound from global DNS & active-instance
// registries while allowing already-running connections to drain (unless
// evicted by a same-StateDir handoff or explicit Close). A retired instance
// will never start a new tsnet.Server or acquire a state-dir lease.
func (t *Tailscale) Deactivate() {
	t.mu.Lock()
	t.retired = true
	t.activated = false
	unreg := t.dnsUnregister
	t.dnsUnregister = nil
	if unreg != nil {
		unreg()
	}
	unregisterActiveTailscale(t)
	t.mu.Unlock()
}

func (t *Tailscale) isFromProvider() bool {
	return t.option.FromProvider || t.option.ProviderName != ""
}

func (t *Tailscale) canOwnStateDir(gen uint64) bool {
	t.mu.Lock()
	ok := !t.closed && !t.retired && t.gen == gen && (!t.isFromProvider() || t.activated)
	t.mu.Unlock()
	return ok
}

func (t *Tailscale) usesDialerProxyGroup(groupName string) bool {
	if t.option.DialerProxy == "" {
		return false
	}
	if t.option.DialerProxy == groupName {
		return true
	}
	tun, ok := t.option.NewTunnel().(proxydialer.Tunnel)
	if !ok || tun == nil {
		return false
	}
	proxies := tun.Proxies()
	type groupMembers interface {
		Proxies() []C.Proxy
	}
	visited := make(map[string]bool)
	var walk func(name string) bool
	walk = func(name string) bool {
		if name == groupName {
			return true
		}
		if visited[name] {
			return false
		}
		visited[name] = true
		p, exists := proxies[name]
		if !exists || p == nil {
			return false
		}
		if gm, isGroup := p.Adapter().(groupMembers); isGroup {
			for _, m := range gm.Proxies() {
				if m != nil && walk(m.Name()) {
					return true
				}
			}
		}
		if dp := p.ProxyInfo().DialerProxy; dp != "" {
			return walk(dp)
		}
		return false
	}
	return walk(t.option.DialerProxy)
}

func (t *Tailscale) isClosed() bool {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	return closed
}

// deriveServerContext returns a child context that cancels when either parent
// or serverCtx is canceled.
func deriveServerContext(parent, serverCtx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(serverCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

type trackedSysConn struct {
	net.Conn
	t         *Tailscale
	id        uint64
	closeOnce sync.Once
}

func (c *trackedSysConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.t.removeSysConn(c.id)
		err = c.Conn.Close()
	})
	return err
}

func (c *trackedSysConn) Upstream() any {
	return c.Conn
}

func (t *Tailscale) registerSysConn(gen uint64, conn net.Conn) (net.Conn, bool) {
	t.sysConnMu.Lock()
	if t.isClosed() || t.netGen.Load() != gen {
		t.sysConnMu.Unlock()
		_ = conn.Close()
		return nil, false
	}
	t.nextSysConnID++
	id := t.nextSysConnID
	t.activeSysConns[id] = conn
	t.sysConnMu.Unlock()
	return &trackedSysConn{Conn: conn, t: t, id: id}, true
}

func (t *Tailscale) removeSysConn(id uint64) {
	t.sysConnMu.Lock()
	delete(t.activeSysConns, id)
	t.sysConnMu.Unlock()
}

func (t *Tailscale) closeAllTrackedSysConns(advanceGen bool) {
	t.sysConnMu.Lock()
	if advanceGen {
		t.netGen.Add(1)
	}
	if len(t.activeSysConns) == 0 {
		t.sysConnMu.Unlock()
		return
	}
	conns := make([]net.Conn, 0, len(t.activeSysConns))
	for id, c := range t.activeSysConns {
		conns = append(conns, c)
		delete(t.activeSysConns, id)
	}
	t.sysConnMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

func (t *Tailscale) bootstrapResolverForHost(host string) resolver.Resolver {
	pickSafe := func(r resolver.Resolver) resolver.Resolver {
		if r == nil || !r.Invalid() {
			return nil
		}
		type tailscaleSafeResolver interface {
			BootstrapResolverExcludingTailscale(host, name string) resolver.Resolver
		}
		switch rr := r.(type) {
		case tailscaleSafeResolver:
			return rr.BootstrapResolverExcludingTailscale(host, t.Name())
		case dns.Resolvers:
			return rr.Resolver.BootstrapResolverExcludingTailscale(host, t.Name())
		default:
			return r
		}
	}

	_, proxyRes, directRes := resolver.SnapshotGlobalResolvers()
	if candidate := pickSafe(proxyRes); candidate != nil {
		return candidate
	}
	if candidate := pickSafe(directRes); candidate != nil {
		return candidate
	}
	return resolver.SystemResolver
}

func (t *Tailscale) lookupBootstrapIP(ctx context.Context, host string) ([]netip.Addr, error) {
	t.bootstrapping.Add(1)
	defer t.bootstrapping.Add(-1)

	r := t.bootstrapResolverForHost(host)
	return resolver.LookupIPWithResolver(ctx, host, r)
}

type tailscaleBootstrapResolver struct {
	t *Tailscale
}

var _ resolver.Resolver = tailscaleBootstrapResolver{}

func (r tailscaleBootstrapResolver) LookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return r.t.lookupBootstrapIP(ctx, host)
}

func (r tailscaleBootstrapResolver) LookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	r.t.bootstrapping.Add(1)
	defer r.t.bootstrapping.Add(-1)
	return resolver.LookupIPv4WithResolver(ctx, host, r.t.bootstrapResolverForHost(host))
}

func (r tailscaleBootstrapResolver) LookupIPv6(ctx context.Context, host string) ([]netip.Addr, error) {
	r.t.bootstrapping.Add(1)
	defer r.t.bootstrapping.Add(-1)
	return resolver.LookupIPv6WithResolver(ctx, host, r.t.bootstrapResolverForHost(host))
}

func (r tailscaleBootstrapResolver) ResolveECH(ctx context.Context, host string) ([]byte, error) {
	r.t.bootstrapping.Add(1)
	defer r.t.bootstrapping.Add(-1)
	res := r.t.bootstrapResolverForHost(host)
	if res == nil {
		return nil, resolver.ErrIPNotFound
	}
	return res.ResolveECH(ctx, host)
}

func (r tailscaleBootstrapResolver) ExchangeContext(ctx context.Context, m *D.Msg) (*D.Msg, error) {
	r.t.bootstrapping.Add(1)
	defer r.t.bootstrapping.Add(-1)
	host := ""
	if m != nil && len(m.Question) > 0 {
		host = strings.TrimSuffix(m.Question[0].Name, ".")
	}
	res := r.t.bootstrapResolverForHost(host)
	if res == nil {
		return nil, resolver.ErrIPNotFound
	}
	return res.ExchangeContext(ctx, m)
}

func (r tailscaleBootstrapResolver) Invalid() bool    { return true }
func (r tailscaleBootstrapResolver) ClearCache()      {}
func (r tailscaleBootstrapResolver) ResetConnection() {}

func (t *Tailscale) buildServer(serverCtx context.Context) (*tsnet.Server, error) {
	authKey := t.option.AuthKey
	if t.option.AuthKeyFile != "" {
		var err error
		if authKey, err = readSafeTailscaleFile(t.option.AuthKeyFile); err != nil {
			return nil, fmt.Errorf("read auth-key-file: %w", err)
		}
	} else {
		var err error
		if authKey, err = loadTailscaleSecret(authKey); err != nil {
			return nil, fmt.Errorf("load auth-key: %w", err)
		}
	}
	if strings.HasPrefix(authKey, "tskey-client-") && len(t.option.AdvertiseTags) == 0 {
		return nil, errors.New("advertise-tags is required when using an OAuth client secret in auth-key")
	}
	clientSecret, err := loadTailscaleSecret(t.option.ClientSecret)
	if err != nil {
		return nil, fmt.Errorf("load client-secret: %w", err)
	}
	idToken, err := loadTailscaleSecret(t.option.IDToken)
	if err != nil {
		return nil, fmt.Errorf("load id-token: %w", err)
	}

	srv := &tsnet.Server{
		Dir:           t.option.StateDir,
		Hostname:      t.option.Hostname,
		AuthKey:       authKey,
		ClientID:      t.option.ClientID,
		ClientSecret:  clientSecret,
		IDToken:       idToken,
		Audience:      t.option.Audience,
		ControlURL:    t.option.ControlURL,
		Tailnet:       t.option.Tailnet,
		Ephemeral:     t.option.Ephemeral,
		Port:          uint16(t.option.ListenPort),
		DerpOnly:      t.option.DerpOnly,
		DerpWebsocket: t.option.DerpWebsocket,
		ForceReauth:   t.option.ForceReauth,
		AdvertiseTags: t.option.AdvertiseTags,
		ExtraRootCAs:  ca.GetCertPool(),
		SystemDialer: func(ctx context.Context, network, address string) (net.Conn, error) {
			dialCtx, release := deriveServerContext(ctx, serverCtx)
			defer release()
			dialCtx = withTailscaleVisited(dialCtx, t)
			t.bootstrapping.Add(1)
			defer t.bootstrapping.Add(-1)

			netGen := t.netGen.Load()
			if log.IsDebugEnabled() {
				log.Debugln("[Tailscale](%s) SystemDialer: start dial %s %s", t.Name(), network, address)
			}
			conn, err := t.dialer.DialContext(dialCtx, network, address)
			if log.IsDebugEnabled() {
				log.Debugln("[Tailscale](%s) SystemDialer: finish dial %s %s, err: %v", t.Name(), network, address, err)
			}
			if err != nil {
				return nil, err
			}
			tracked, ok := t.registerSysConn(netGen, conn)
			if !ok {
				return nil, net.ErrClosed
			}
			return tracked, nil
		},
		SystemPacketListener: func(ctx context.Context, network, address string) (net.PacketConn, error) {
			listenCtx, release := deriveServerContext(ctx, serverCtx)
			defer release()
			listenCtx = withTailscaleVisited(listenCtx, t)
			t.bootstrapping.Add(1)
			defer t.bootstrapping.Add(-1)

			if log.IsDebugEnabled() {
				log.Debugln("[Tailscale](%s) SystemPacketListener: start listen %s %s", t.Name(), network, address)
			}
			var rAddrPort netip.AddrPort
			if strings.HasSuffix(network, "6") {
				rAddrPort = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
			} else {
				rAddrPort = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
			}
			// Return the native PacketConn unwrapped so Linux batching and
			// sockopts concrete *net.UDPConn checks keep working.
			pc, err := t.dialer.ListenPacket(listenCtx, network, address, rAddrPort)
			if log.IsDebugEnabled() {
				log.Debugln("[Tailscale](%s) SystemPacketListener: finish listen %s %s, err: %v", t.Name(), network, address, err)
			}
			return pc, err
		},
		LookupHook: func(ctx context.Context, host string) ([]netip.Addr, error) {
			lookupCtx, release := deriveServerContext(ctx, serverCtx)
			defer release()
			lookupCtx = withTailscaleVisited(lookupCtx, t)

			if log.IsDebugEnabled() {
				log.Debugln("[Tailscale](%s) LookupHook: start lookup %s", t.Name(), host)
			}
			ips, err := t.lookupBootstrapIP(lookupCtx, host)
			if log.IsDebugEnabled() {
				log.Debugln("[Tailscale](%s) LookupHook: finish lookup %s, ips: %v, err: %v", t.Name(), host, ips, err)
			}
			return ips, err
		},
		UserLogf: func(format string, args ...any) {
			log.Infoln("[Tailscale](%s) %s", t.Name(), fmt.Sprintf(format, args...))
		},
		Logf: func(format string, args ...any) {
			if !log.IsDebugEnabled() {
				return
			}
			log.Debugln("[Tailscale](%s) %s", t.Name(), fmt.Sprintf(format, args...))
		},
	}
	if t.useMemStore {
		srv.Store = new(mem.Store)
		srv.Dir = ""
	}
	return srv, nil
}

func (t *Tailscale) ensureRunning(ctx context.Context) (*tsnet.Server, *netstack.Impl, error) {
	if hasTailscaleVisited(ctx, t) {
		return nil, nil, errTailscaleDialerProxyCycle
	}

	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, nil, errTailscaleClosed
		}
		if t.ready && t.server != nil && t.netStack != nil {
			srv, ns := t.server, t.netStack
			t.mu.Unlock()
			return srv, ns, nil
		}
		if t.retired {
			t.mu.Unlock()
			return nil, nil, errTailscaleRetired
		}
		if t.isFromProvider() && !t.activated {
			t.mu.Unlock()
			return nil, nil, errTailscaleUnactivated
		}

		// Trigger a (re)start attempt if no server is running or starting.
		if !t.starting && t.server == nil {
			if t.lastErr != nil && !t.lastFailAt.IsZero() && time.Since(t.lastFailAt) < tailscaleStartRetryCooldown {
				err := t.lastErr
				t.mu.Unlock()
				return nil, nil, err
			}
			t.starting = true
			t.gen++
			t.lastErr = nil
			gen := t.gen
			serverCtx, watchCancel := context.WithCancel(t.ctx)
			t.watchCancel = watchCancel
			startDone := make(chan struct{})
			t.startDone = startDone
			if t.readyCh == nil {
				t.readyCh = make(chan struct{})
			}
			go t.startServer(serverCtx, watchCancel, gen, startDone)
		}
		readyCh := t.readyCh
		t.mu.Unlock()

		select {
		case <-readyCh:
			t.mu.Lock()
			if t.closed {
				t.mu.Unlock()
				return nil, nil, errTailscaleClosed
			}
			if t.ready && t.server != nil && t.netStack != nil {
				srv, ns := t.server, t.netStack
				t.mu.Unlock()
				return srv, ns, nil
			}
			if t.retired {
				t.mu.Unlock()
				return nil, nil, errTailscaleRetired
			}
			if !t.starting && t.server == nil && t.lastErr != nil {
				err := t.lastErr
				t.mu.Unlock()
				return nil, nil, err
			}
			t.mu.Unlock()
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-t.ctx.Done():
			return nil, nil, errTailscaleClosed
		}
	}
}

func (t *Tailscale) failStartAttempt(gen uint64, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gen != gen {
		return
	}
	t.starting = false
	t.startDone = nil
	t.watchCancel = nil
	t.ready = false
	t.netStack = nil
	t.lastErr = err
	t.lastFailAt = time.Now()
	if t.readyCh != nil {
		close(t.readyCh)
		t.readyCh = make(chan struct{})
	}
}

func (t *Tailscale) startServer(serverCtx context.Context, serverCancel context.CancelFunc, gen uint64, startDone chan struct{}) {
	abortStart := func(srv *tsnet.Server, acquiredLease bool, err error) {
		serverCancel()
		if srv != nil {
			t.mu.Lock()
			if t.gen == gen && t.server == srv {
				t.server = nil
			}
			t.mu.Unlock()
			_ = srv.Close()
		}
		// Close startDone BEFORE releasing the state-dir lease so any
		// closeForHandoff() holding slot.mu and waiting on startDone cannot
		// deadlock with releaseStateLease(). t.starting remains true until
		// failStartAttempt() runs below, preventing any concurrent retry race.
		close(startDone)
		if acquiredLease {
			releaseStateLease(t.stateDirKey, t)
		}
		t.failStartAttempt(gen, err)
	}

	if !t.canOwnStateDir(gen) || serverCtx.Err() != nil {
		abortStart(nil, false, errTailscaleClosed)
		return
	}

	if !acquireStateLease(t.stateDirKey, t, gen) {
		abortStart(nil, false, errTailscaleRetired)
		return
	}
	if !t.canOwnStateDir(gen) || serverCtx.Err() != nil {
		abortStart(nil, true, errTailscaleClosed)
		return
	}

	srv, err := t.buildServer(serverCtx)
	if err != nil {
		abortStart(nil, true, err)
		return
	}

	if !t.canOwnStateDir(gen) || serverCtx.Err() != nil {
		abortStart(nil, true, errTailscaleClosed)
		return
	}

	if err := srv.Start(); err != nil {
		abortStart(srv, true, err)
		return
	}

	// Verify we were not closed, retired, or superseded while Start() ran.
	t.mu.Lock()
	if t.closed || t.retired || t.gen != gen {
		t.mu.Unlock()
		abortStart(srv, true, errTailscaleClosed)
		return
	}
	t.server = srv
	t.mu.Unlock()

	prefCtx, prefCancel := context.WithTimeout(serverCtx, 30*time.Second)
	err = t.applyPrefs(prefCtx, srv)
	prefCancel()
	if err != nil {
		abortStart(srv, true, err)
		return
	}

	t.mu.Lock()
	if t.closed || t.retired || t.gen != gen {
		t.mu.Unlock()
		abortStart(srv, true, errTailscaleClosed)
		return
	}
	t.starting = false
	t.startDone = nil
	t.mu.Unlock()
	close(startDone)

	go t.watchBackendState(serverCtx, srv, gen)
	go t.healthWatchdog(serverCtx, srv, gen)
}

func (t *Tailscale) markReady(gen uint64, srv *tsnet.Server, ns *netstack.Impl) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.gen != gen || t.server != srv {
		return
	}
	t.netStack = ns
	t.lastErr = nil
	if !t.ready {
		t.ready = true
		if t.readyCh != nil {
			close(t.readyCh)
		}
	}
}

func (t *Tailscale) markNotReady(gen uint64, srv *tsnet.Server, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.gen != gen || t.server != srv {
		return
	}
	if err != nil {
		t.lastErr = err
	}
	if t.ready {
		t.ready = false
		t.netStack = nil
		t.readyCh = make(chan struct{})
	}
}

func (t *Tailscale) watchBackendState(serverCtx context.Context, srv *tsnet.Server, gen uint64) {
	hasExitNode := t.option.ExitNode != ""
	watchOpts := ipn.NotifyInitialState | ipn.NotifyInitialStatus | ipn.NotifyInitialPrefs
	if hasExitNode {
		watchOpts |= ipn.NotifyPeerChanges | ipn.NotifyPeerPatches
	}

	backoff := tailscaleWatcherMinBackoff
	for {
		if serverCtx.Err() != nil {
			return
		}
		lc, err := srv.LocalClient()
		if err != nil {
			t.markNotReady(gen, srv, err)
			if !sleepContext(serverCtx, backoff) {
				return
			}
			backoff = min(backoff*2, tailscaleWatcherMaxBackoff)
			continue
		}

		watcher, err := lc.WatchIPNBus(serverCtx, watchOpts)
		if err != nil {
			t.markNotReady(gen, srv, err)
			if !sleepContext(serverCtx, backoff) {
				return
			}
			backoff = min(backoff*2, tailscaleWatcherMaxBackoff)
			continue
		}

		watchStarted := time.Now()
		t.consumeIPNWatcher(serverCtx, srv, watcher, gen, hasExitNode)
		_ = watcher.Close()

		if serverCtx.Err() != nil {
			return
		}
		// Only reset backoff after a sustained healthy watch interval so
		// rapid subscribe-then-EOF loops still back off cleanly.
		if time.Since(watchStarted) >= tailscaleWatcherHealthyWindow {
			backoff = tailscaleWatcherMinBackoff
		}
		if !sleepContext(serverCtx, backoff) {
			return
		}
		backoff = min(backoff*2, tailscaleWatcherMaxBackoff)
	}
}

func (t *Tailscale) consumeIPNWatcher(serverCtx context.Context, srv *tsnet.Server, watcher interface{ Next() (ipn.Notify, error) }, gen uint64, hasExitNode bool) {
	var (
		state           ipn.State
		exitNodeApplied bool
		lastExitTry     time.Time
	)
	explicitExitNode := tailscaleExitNodeNeedsStatus(t.option)
	autoAnyExitNode := isAutoAnyExitNode(t.option.ExitNode)

	tryPublishReady := func(statusHint *ipnstate.Status, forceReconcile bool) {
		if state != ipn.Running {
			return
		}
		if explicitExitNode {
			if !exitNodeApplied || forceReconcile {
				if !forceReconcile && time.Since(lastExitTry) < 500*time.Millisecond && statusHint == nil {
					return
				}
				lastExitTry = time.Now()
				applied, err := t.reconcileExitNode(serverCtx, srv)
				if err != nil || !applied {
					if exitNodeApplied {
						exitNodeApplied = false
						t.markNotReady(gen, srv, err)
					}
					if err != nil && log.IsDebugEnabled() {
						log.Debugln("[Tailscale](%s) waiting to apply exit-node %q: %v", t.Name(), t.option.ExitNode, err)
					}
					return
				}
				exitNodeApplied = true
			}
		} else if autoAnyExitNode {
			if !exitNodeApplied || forceReconcile {
				if !forceReconcile && time.Since(lastExitTry) < 500*time.Millisecond && statusHint == nil {
					return
				}
				lastExitTry = time.Now()
				ok, err := t.verifyAutoAnyExitNode(serverCtx, srv, statusHint)
				if err != nil || !ok {
					if exitNodeApplied {
						exitNodeApplied = false
						t.markNotReady(gen, srv, err)
					}
					if log.IsDebugEnabled() {
						log.Debugln("[Tailscale](%s) waiting for auto:any exit-node selection: %v", t.Name(), err)
					}
					return
				}
				exitNodeApplied = true
			}
		}

		ns, err := srv.Netstack(serverCtx)
		if err != nil {
			return
		}
		t.markReady(gen, srv, ns)
	}

	retryCh := make(chan struct{}, 1)
	var retryTimer *time.Timer
	scheduleExitRetry := func() {
		if !hasExitNode || state != ipn.Running || exitNodeApplied {
			return
		}
		if retryTimer == nil {
			retryTimer = time.AfterFunc(tailscaleExitNodeRetryDelay, func() {
				select {
				case retryCh <- struct{}{}:
				default:
				}
			})
		} else {
			retryTimer.Reset(tailscaleExitNodeRetryDelay)
		}
	}
	defer func() {
		if retryTimer != nil {
			retryTimer.Stop()
		}
	}()

	notifyCh := make(chan struct {
		n   ipn.Notify
		err error
	}, 1)
	go func() {
		for {
			n, err := watcher.Next()
			select {
			case notifyCh <- struct {
				n   ipn.Notify
				err error
			}{n, err}:
			case <-serverCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-serverCtx.Done():
			return
		case <-retryCh:
			if state == ipn.Running && hasExitNode && !exitNodeApplied {
				tryPublishReady(nil, true)
				scheduleExitRetry()
			}
		case res := <-notifyCh:
			if res.err != nil {
				// Clear readiness on watcher stream loss so callers do not
				// rely on stale state until the watcher reconnects and re-verifies.
				exitNodeApplied = false
				t.markNotReady(gen, srv, res.err)
				return
			}
			n := res.n
			if n.InitialStatus != nil {
				if parsed, ok := parseBackendState(n.InitialStatus.BackendState); ok {
					state = parsed
				}
				if state == ipn.Running {
					tryPublishReady(n.InitialStatus, false)
					scheduleExitRetry()
				} else {
					exitNodeApplied = false
					t.markNotReady(gen, srv, nil)
				}
			}
			if n.State != nil {
				prev := state
				state = *n.State
				if state == ipn.Running {
					if prev != ipn.Running {
						exitNodeApplied = false
					}
					tryPublishReady(nil, false)
					scheduleExitRetry()
				} else {
					exitNodeApplied = false
					t.markNotReady(gen, srv, nil)
				}
			}
			if state == ipn.Running && hasExitNode && (len(n.PeersChanged) > 0 || len(n.PeerChangedPatch) > 0 || len(n.PeersRemoved) > 0 || n.SelfChange != nil || n.Prefs != nil) {
				tryPublishReady(nil, true)
				scheduleExitRetry()
			}
		}
	}
}

func parseBackendState(s string) (ipn.State, bool) {
	switch s {
	case "NoState":
		return ipn.NoState, true
	case "InUseOtherUser":
		return ipn.InUseOtherUser, true
	case "NeedsLogin":
		return ipn.NeedsLogin, true
	case "NeedsMachineAuth":
		return ipn.NeedsMachineAuth, true
	case "Stopped":
		return ipn.Stopped, true
	case "Starting":
		return ipn.Starting, true
	case "Running":
		return ipn.Running, true
	default:
		return ipn.NoState, false
	}
}

// healthWatchdog performs DarkWake-safe short-sleep health probing and
// recovers from stuck UDP4Unbound states on Linux & macOS.
func (t *Tailscale) healthWatchdog(serverCtx context.Context, srv *tsnet.Server, gen uint64) {
	ticker := time.NewTicker(tailscaleHealthCheckPeriod)
	defer ticker.Stop()

	lastWall := time.Now().Round(0)
	udpUnboundTicks := 0

	for {
		select {
		case <-serverCtx.Done():
			return
		case <-ticker.C:
			nowWall := time.Now().Round(0)
			elapsed := nowWall.Sub(lastWall)
			lastWall = nowWall

			// Short sleep/wake (e.g. 30s..10m): probe health instead of
			// unconditionally rebinding (avoids disrupting macOS ~55s DarkWake).
			if elapsed >= tailscaleShortWakeMin && elapsed < tailscaleLongWakeThreshold {
				if !t.isServerHealthy(serverCtx, srv) {
					log.Warnln("[Tailscale](%s) wake health probe failed after %v jump; resetting network", t.Name(), elapsed.Round(time.Second))
					t.ResetNetwork("wake-probe-failed")
					udpUnboundTicks = 0
					continue
				}
			}

			if !t.option.DerpOnly {
				if sys := srv.Sys(); sys != nil {
					if ms, ok := sys.MagicSock.GetOK(); ok && ms != nil && ms.UDP4Unbound() {
						nm, nmOK := sys.NetMon.GetOK()
						// Only treat UDP4Unbound as stuck when the host actually has IPv4
						// connectivity; IPv6-only networks legitimately leave UDP4 unbound.
						if !nmOK || nm == nil || nm.InterfaceState().HaveV4 {
							udpUnboundTicks++
							if udpUnboundTicks >= 2 {
								log.Warnln("[Tailscale](%s) UDP4 socket stuck unbound; resetting network", t.Name())
								t.ResetNetwork("udp4-unbound")
								udpUnboundTicks = 0
							}
							continue
						}
					}
				}
			}
			udpUnboundTicks = 0
		}
	}
}

func (t *Tailscale) isServerHealthy(ctx context.Context, srv *tsnet.Server) bool {
	sys := srv.Sys()
	if sys == nil {
		return true
	}
	if !t.option.DerpOnly {
		if ms, ok := sys.MagicSock.GetOK(); ok && ms != nil && ms.UDP4Unbound() {
			nm, nmOK := sys.NetMon.GetOK()
			if !nmOK || nm == nil || nm.InterfaceState().HaveV4 {
				return false
			}
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	lc, err := srv.LocalClient()
	if err != nil {
		return false
	}
	st, err := lc.StatusWithoutPeers(probeCtx)
	if err != nil {
		return false
	}
	if st.BackendState != "Running" {
		return true // don't thrash while NeedsLogin / Starting
	}
	// If Health reports control/DERP disconnection warnings, trigger recovery.
	for _, w := range st.Health {
		lw := strings.ToLower(w)
		if strings.Contains(lw, "not connected to") || strings.Contains(lw, "unable to connect") || strings.Contains(lw, "derp") {
			return false
		}
	}
	return true
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// ResetNetwork debounces and serializes network/proxy recovery for this
// outbound: flushes caches, closes stale SystemDial TCP connections, and
// triggers tsnet/netmon/magicsock rebind + ReSTUN.
func (t *Tailscale) ResetNetwork(reason string) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	// Clear startup failure cooldown so the next request can retry immediately.
	t.lastFailAt = time.Time{}
	t.resetReason = reason
	t.resetPending = true
	if t.resetTimer == nil {
		t.resetTimer = time.AfterFunc(tailscaleResetDebounce, t.runDebouncedReset)
	} else {
		t.resetTimer.Reset(tailscaleResetDebounce)
	}
	t.mu.Unlock()
}

func (t *Tailscale) runDebouncedReset() {
	t.mu.Lock()
	if t.closed || !t.resetPending || t.resetRunning {
		t.mu.Unlock()
		return
	}
	t.resetPending = false
	t.resetRunning = true
	reason := t.resetReason
	srv := t.server
	t.mu.Unlock()

	t.executeNetworkReset(srv, reason)

	t.mu.Lock()
	t.resetRunning = false
	// If another ResetNetwork arrived during executeNetworkReset, schedule it
	// through the debounce timer instead of immediately bypassing debounce.
	if t.resetPending && !t.closed {
		if t.resetTimer == nil {
			t.resetTimer = time.AfterFunc(tailscaleResetDebounce, t.runDebouncedReset)
		} else {
			t.resetTimer.Reset(tailscaleResetDebounce)
		}
	}
	t.mu.Unlock()
}

func (t *Tailscale) executeNetworkReset(srv *tsnet.Server, reason string) {
	iface.FlushCache()
	if t.dnsResolver != nil {
		t.dnsResolver.ClearCache()
	}
	// Advance netGen and detach pre-reset tracked sockets atomically under
	// sysConnMu so newly dialed sockets from the new generation are never swept.
	t.closeAllTrackedSysConns(true)
	if srv == nil {
		return
	}
	if log.IsDebugEnabled() {
		log.Debugln("[Tailscale](%s) ResetNetwork(%s)", t.Name(), reason)
	}
	srv.ResetNetwork(reason)
	if sys := srv.Sys(); sys != nil {
		if ms, ok := sys.MagicSock.GetOK(); ok && ms != nil {
			_ = ms.DebugBreakDERPConns()
		}
	}
}

func (t *Tailscale) applyPrefs(ctx context.Context, srv *tsnet.Server) error {
	mp, err := buildTailscaleMaskedPrefs(t.option)
	if err != nil {
		return err
	}
	if mp == nil {
		return nil
	}
	lc, err := srv.LocalClient()
	if err != nil {
		return err
	}
	_, err = lc.EditPrefs(ctx, mp)
	return err
}

func (t *Tailscale) verifyAutoAnyExitNode(ctx context.Context, srv *tsnet.Server, statusHint *ipnstate.Status) (bool, error) {
	st := statusHint
	if st == nil {
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		lc, err := srv.LocalClient()
		if err != nil {
			return false, err
		}
		st, err = lc.StatusWithoutPeers(probeCtx)
		if err != nil {
			return false, err
		}
	}
	if st == nil || st.ExitNodeStatus == nil || st.ExitNodeStatus.ID == "" {
		return false, errors.New("auto:any exit-node not yet selected")
	}
	if !st.ExitNodeStatus.Online {
		return false, fmt.Errorf("auto:any exit-node %s is offline", st.ExitNodeStatus.ID)
	}
	return true, nil
}

func (t *Tailscale) reconcileExitNode(ctx context.Context, srv *tsnet.Server) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	lc, err := srv.LocalClient()
	if err != nil {
		return false, err
	}
	status, err := lc.Status(ctx)
	if err != nil {
		return false, err
	}
	wantID, err := resolveExitNodeID(t.option.ExitNode, status)
	if err != nil {
		return false, err
	}
	prefs, err := lc.GetPrefs(ctx)
	if err != nil {
		return false, err
	}
	lanOK := t.option.ExitNodeAllowLANAccess == nil || prefs.ExitNodeAllowLANAccess == *t.option.ExitNodeAllowLANAccess
	if status.ExitNodeStatus != nil &&
		status.ExitNodeStatus.ID == wantID &&
		status.ExitNodeStatus.Online &&
		prefs.ExitNodeID == wantID &&
		lanOK {
		return true, nil
	}

	mp := &ipn.MaskedPrefs{
		ExitNodeID:      wantID,
		ExitNodeIDSet:   true,
		ExitNodeIPSet:   true,
		AutoExitNodeSet: true,
	}
	if t.option.ExitNodeAllowLANAccess != nil {
		mp.ExitNodeAllowLANAccess = *t.option.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
	}

	if _, err = lc.EditPrefs(ctx, mp); err != nil {
		return false, err
	}

	// Re-fetch status to verify the exact resolved exit node is active and online.
	status, err = lc.Status(ctx)
	if err != nil {
		return false, err
	}
	if status.ExitNodeStatus != nil && status.ExitNodeStatus.ID == wantID && status.ExitNodeStatus.Online {
		return true, nil
	}
	return false, fmt.Errorf("exit-node %q (%s) applied but ExitNodeStatus not yet active/online", t.option.ExitNode, wantID)
}

func resolveExitNodeID(target string, status *ipnstate.Status) (tailcfg.StableNodeID, error) {
	if status == nil || target == "" {
		return "", errors.New("exit-node target or status is empty")
	}
	trimmedTarget := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target)), ".")
	parsedIP, parseErr := netip.ParseAddr(target)
	isIP := parseErr == nil
	if isIP {
		parsedIP = parsedIP.Unmap()
	}

	var fqdnMatches []tailcfg.StableNodeID
	var hostMatches []tailcfg.StableNodeID
	for _, peer := range status.Peer {
		if peer == nil || !peer.ExitNodeOption {
			continue
		}
		if string(peer.ID) == target {
			return peer.ID, nil
		}
		if isIP {
			for _, ip := range peer.TailscaleIPs {
				if ip.Unmap() == parsedIP {
					return peer.ID, nil
				}
			}
		}
		if trimmedTarget != "" {
			if strings.TrimSuffix(strings.ToLower(peer.DNSName), ".") == trimmedTarget {
				fqdnMatches = append(fqdnMatches, peer.ID)
			} else if strings.ToLower(peer.HostName) == trimmedTarget {
				hostMatches = append(hostMatches, peer.ID)
			}
		}
	}
	if len(fqdnMatches) == 1 {
		return fqdnMatches[0], nil
	}
	if len(fqdnMatches) > 1 {
		return "", fmt.Errorf("ambiguous exit-node DNS name %q matches %d eligible peers; specify IP or StableNodeID", target, len(fqdnMatches))
	}
	if len(hostMatches) == 1 {
		return hostMatches[0], nil
	}
	if len(hostMatches) > 1 {
		return "", fmt.Errorf("ambiguous exit-node hostname %q matches %d eligible peers; specify FQDN, IP, or StableNodeID", target, len(hostMatches))
	}
	return "", fmt.Errorf("exit-node %q not found among peers advertising exit routes", target)
}

func buildTailscaleMaskedPrefs(option TailscaleOption) (*ipn.MaskedPrefs, error) {
	var mp ipn.MaskedPrefs
	changed := false

	if option.AcceptDNS != nil {
		mp.CorpDNS = *option.AcceptDNS
		mp.CorpDNSSet = true
		changed = true
	}
	if option.AcceptRoutes != nil {
		mp.RouteAll = *option.AcceptRoutes
		mp.RouteAllSet = true
		changed = true
	}
	if option.ShieldsUp != nil {
		mp.ShieldsUp = *option.ShieldsUp
		mp.ShieldsUpSet = true
		changed = true
	}
	if option.Tailnet != "" {
		mp.Tailnet = option.Tailnet
		mp.TailnetSet = true
		changed = true
	}
	if option.RelayServerPort != nil {
		port := uint16(*option.RelayServerPort)
		mp.RelayServerPort = &port
		mp.RelayServerPortSet = true
		changed = true
	}
	if len(option.RelayServerStaticEndpoints) > 0 {
		eps := make([]netip.AddrPort, 0, len(option.RelayServerStaticEndpoints))
		for _, raw := range option.RelayServerStaticEndpoints {
			ap, err := netip.ParseAddrPort(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid relay-server-static-endpoints %q: %w", raw, err)
			}
			eps = append(eps, ap)
		}
		mp.RelayServerStaticEndpoints = eps
		mp.RelayServerStaticEndpointsSet = true
		changed = true
	}

	if option.ExitNode == "" {
		// Explicitly clear any stale persisted exit-node preference.
		mp.ExitNodeIDSet = true
		mp.ExitNodeIPSet = true
		mp.AutoExitNodeSet = true
		changed = true
	} else if strings.HasPrefix(option.ExitNode, "auto:") {
		autoExitNode, ok := ipn.ParseAutoExitNodeString(option.ExitNode)
		if !ok || autoExitNode != ipn.AnyExitNode {
			return nil, fmt.Errorf("unsupported auto exit-node %q: only \"auto:any\" is supported", option.ExitNode)
		}
		mp.ExitNodeIDSet = true
		mp.ExitNodeIPSet = true
		mp.AutoExitNode = autoExitNode
		mp.AutoExitNodeSet = true
		changed = true
	}

	if option.ExitNodeAllowLANAccess != nil && !tailscaleExitNodeNeedsStatus(option) {
		mp.ExitNodeAllowLANAccess = *option.ExitNodeAllowLANAccess
		mp.ExitNodeAllowLANAccessSet = true
		changed = true
	}
	if !changed {
		return nil, nil
	}
	return &mp, nil
}

func tailscaleExitNodeNeedsStatus(option TailscaleOption) bool {
	if option.ExitNode == "" {
		return false
	}
	return !strings.HasPrefix(option.ExitNode, "auto:")
}

func (t *Tailscale) filterIPsForPrefer(ips []netip.Addr) ([]netip.Addr, error) {
	if len(ips) == 0 {
		return nil, resolver.ErrIPNotFound
	}
	v4s, v6s := resolver.SortationAddr(ips)
	switch t.prefer {
	case C.IPv4Only:
		if len(v4s) == 0 {
			return nil, resolver.ErrIPVersion
		}
		return v4s, nil
	case C.IPv6Only:
		if len(v6s) == 0 {
			return nil, resolver.ErrIPVersion
		}
		return v6s, nil
	case C.IPv6Prefer:
		return append(v6s, v4s...), nil
	default:
		return append(v4s, v6s...), nil
	}
}

func (t *Tailscale) lookupTargetIPs(ctx context.Context, srv *tsnet.Server, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return t.filterIPsForPrefer([]netip.Addr{ip.Unmap()})
	}
	network := "ip"
	switch t.prefer {
	case C.IPv4Only:
		network = "ip4"
	case C.IPv6Only:
		network = "ip6"
	}
	ips, err := srv.LookupIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	return t.filterIPsForPrefer(ips)
}

func selectTailscaleSrcIP(srv *tsnet.Server, dst netip.Addr) (netip.Addr, error) {
	v4, v6 := srv.TailscaleIPs()
	if dst.Is6() {
		if !v6.IsValid() {
			return netip.Addr{}, fmt.Errorf("tailscale node has no IPv6 address to dial %s", dst)
		}
		return v6, nil
	}
	if !v4.IsValid() {
		return netip.Addr{}, fmt.Errorf("tailscale node has no IPv4 address to dial %s", dst)
	}
	return v4, nil
}

type tailscaleDialTarget struct {
	src netip.Addr
	dst netip.AddrPort
}

func (t *Tailscale) dialTailscaleTargets(ctx context.Context, ns *netstack.Impl, targets []tailscaleDialTarget) (net.Conn, error) {
	if len(targets) == 1 {
		conn, err := ns.DialContextTCPWithBind(ctx, targets[0].src, targets[0].dst)
		if conn == nil {
			return nil, err
		}
		return conn, err
	}

	// Multi-IP / dual-stack happy-eyeballs & tcp-concurrent fallback so a dead
	// first address does not consume the entire caller deadline.
	type dialRes struct {
		conn net.Conn
		err  error
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan dialRes, len(targets))
	launch := func(tgt tailscaleDialTarget) {
		go func() {
			conn, err := ns.DialContextTCPWithBind(raceCtx, tgt.src, tgt.dst)
			var nc net.Conn
			if conn != nil {
				nc = conn
			}
			select {
			case ch <- dialRes{conn: nc, err: err}:
			default:
				if nc != nil {
					_ = nc.Close()
				}
			}
		}()
	}

	launched := 0
	if dialer.GetTcpConcurrent() {
		for _, tgt := range targets {
			launch(tgt)
			launched++
		}
	} else {
		// Stagger subsequent targets by 300ms (RFC 8305 style), starting the
		// next target immediately if an earlier attempt fails faster.
		launch(targets[0])
		launched = 1
	}

	var errs []error
	finished := 0
	var stagger *time.Timer
	var staggerC <-chan time.Time
	resetStagger := func() {
		if launched >= len(targets) {
			staggerC = nil
			return
		}
		if stagger == nil {
			stagger = time.NewTimer(tailscaleDualStackFallbackWait)
		} else {
			if !stagger.Stop() {
				select {
				case <-stagger.C:
				default:
				}
			}
			stagger.Reset(tailscaleDualStackFallbackWait)
		}
		staggerC = stagger.C
	}
	if launched < len(targets) {
		resetStagger()
	}
	defer func() {
		if stagger != nil {
			stagger.Stop()
		}
	}()

	for finished < len(targets) {
		select {
		case res := <-ch:
			finished++
			if res.err == nil && res.conn != nil {
				cancel()
				// Drain any already-buffered losing connections asynchronously.
				go func(remaining int) {
					for i := 0; i < remaining; i++ {
						if extra := <-ch; extra.err == nil && extra.conn != nil {
							_ = extra.conn.Close()
						}
					}
				}(launched - finished)
				return res.conn, nil
			}
			if res.err != nil {
				errs = append(errs, res.err)
			}
			if launched < len(targets) {
				launch(targets[launched])
				launched++
				resetStagger()
			}
		case <-staggerC:
			if launched < len(targets) {
				launch(targets[launched])
				launched++
				resetStagger()
			}
		case <-ctx.Done():
			cancel()
			go func(remaining int) {
				for i := 0; i < remaining; i++ {
					if extra := <-ch; extra.err == nil && extra.conn != nil {
						_ = extra.conn.Close()
					}
				}
			}(launched - finished)
			return nil, ctx.Err()
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("conn is nil")
	}
	return nil, errors.Join(errs...)
}

func (t *Tailscale) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	srv, ns, err := t.ensureRunning(ctx)
	if err != nil {
		return nil, err
	}

	var ips []netip.Addr
	if metadata.Host != "" {
		ips, err = t.lookupTargetIPs(ctx, srv, metadata.Host)
		if err != nil {
			return nil, err
		}
	} else if metadata.DstIP.IsValid() {
		ips, err = t.filterIPsForPrefer([]netip.Addr{metadata.DstIP.Unmap()})
		if err != nil {
			return nil, err
		}
	} else {
		return nil, errors.New("tailscale: destination address is empty")
	}

	var targets []tailscaleDialTarget
	var srcErrs []error
	for _, ip := range ips {
		src, srcErr := selectTailscaleSrcIP(srv, ip)
		if srcErr != nil {
			srcErrs = append(srcErrs, srcErr)
			continue
		}
		targets = append(targets, tailscaleDialTarget{
			src: src,
			dst: netip.AddrPortFrom(ip, metadata.DstPort),
		})
	}
	if len(targets) == 0 {
		if len(srcErrs) > 0 {
			return nil, errors.Join(srcErrs...)
		}
		return nil, resolver.ErrIPNotFound
	}

	tcpConn, dialErr := t.dialTailscaleTargets(ctx, ns, targets)
	if dialErr != nil {
		return nil, dialErr
	}
	if tcpConn == nil {
		return nil, errors.New("conn is nil")
	}
	return NewConn(tcpConn, t), nil
}

type gonetPacketConn interface {
	net.PacketConn
	ReadWithBuffer(getBuffer func(sizeHint int) []byte) (int, error)
	ReadFromWithBuffer(getBuffer func(sizeHint int) []byte) (int, net.Addr, error)
}

type deadlineCoalescingPacketConn struct {
	gonetPacketConn
	mu           sync.Mutex
	lastReadNano int64
}

func (c *deadlineCoalescingPacketConn) SetReadDeadline(tm time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if tm.IsZero() {
		if err := c.gonetPacketConn.SetReadDeadline(tm); err != nil {
			return err
		}
		c.lastReadNano = 0
		return nil
	}
	nowNano := time.Now().UnixNano()
	newNano := tm.UnixNano()
	if newNano <= nowNano {
		if err := c.gonetPacketConn.SetReadDeadline(tm); err != nil {
			return err
		}
		c.lastReadNano = newNano
		return nil
	}
	// Coalesce ONLY when the previously applied read deadline is still unexpired.
	if c.lastReadNano > nowNano && newNano >= c.lastReadNano && newNano-c.lastReadNano < int64(time.Second) {
		return nil
	}
	if err := c.gonetPacketConn.SetReadDeadline(tm); err != nil {
		return err
	}
	c.lastReadNano = newNano
	return nil
}

func (c *deadlineCoalescingPacketConn) SetDeadline(tm time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.gonetPacketConn.SetDeadline(tm); err != nil {
		return err
	}
	if tm.IsZero() {
		c.lastReadNano = 0
	} else {
		c.lastReadNano = tm.UnixNano()
	}
	return nil
}

func (t *Tailscale) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	srv, ns, err := t.ensureRunning(ctx)
	if err != nil {
		return nil, err
	}
	if err = t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	if !metadata.DstIP.IsValid() {
		return nil, errors.New("tailscale: destination IP is invalid")
	}
	src, err := selectTailscaleSrcIP(srv, metadata.DstIP.Unmap())
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if src.Is6() {
		network = "udp6"
	}
	pc, err := ns.ListenPacket(network, netip.AddrPortFrom(src, 0).String())
	if err != nil {
		return nil, err
	}
	if pc == nil {
		return nil, errors.New("packetConn is nil")
	}
	if gpc, ok := pc.(gonetPacketConn); ok {
		pc = &deadlineCoalescingPacketConn{gonetPacketConn: gpc}
	}
	return NewPacketConn(pc, t), nil
}

func (t *Tailscale) ResolveUDP(ctx context.Context, metadata *C.Metadata) error {
	if metadata.Host != "" {
		srv, _, err := t.ensureRunning(ctx)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		ips, err := t.lookupTargetIPs(ctx, srv, metadata.Host)
		if err != nil {
			return fmt.Errorf("can't resolve ip: %w", err)
		}
		var srcErrs []error
		for _, ip := range ips {
			if _, srcErr := selectTailscaleSrcIP(srv, ip); srcErr == nil {
				metadata.DstIP = ip
				return nil
			} else {
				srcErrs = append(srcErrs, srcErr)
			}
		}
		if len(srcErrs) > 0 {
			return fmt.Errorf("can't resolve ip: %w", errors.Join(srcErrs...))
		}
		return fmt.Errorf("can't resolve ip: %w", resolver.ErrIPNotFound)
	}
	if metadata.DstIP.IsValid() {
		filtered, err := t.filterIPsForPrefer([]netip.Addr{metadata.DstIP.Unmap()})
		if err != nil {
			return err
		}
		metadata.DstIP = filtered[0]
	}
	return nil
}

type tailscaleDNSTransport struct {
	tailscale *Tailscale
}

func (t tailscaleDNSTransport) Address() string {
	return "tailscale://" + t.tailscale.Name()
}

func (t tailscaleDNSTransport) ResetConnection() {
	// Do NOT call t.tailscale.dnsResolver.ResetConnection() here to avoid
	// recursing back into this transport's ResetConnection().
	t.tailscale.ResetNetwork("dns-reset")
}

func (t tailscaleDNSTransport) ExchangeContext(ctx context.Context, msg *D.Msg) (*D.Msg, error) {
	if len(msg.Question) != 1 {
		return nil, fmt.Errorf("tailscale DNS expects exactly 1 question, got %d", len(msg.Question))
	}
	if hasTailscaleVisited(ctx, t.tailscale) {
		return nil, errors.New("tailscale DNS recursion detected")
	}
	if t.tailscale.bootstrapping.Load() > 0 && !t.tailscale.isReady() {
		return nil, errors.New("tailscale DNS unavailable while bootstrapping")
	}
	srv, _, err := t.tailscale.ensureRunning(ctx)
	if err != nil {
		return nil, err
	}
	// Pack a private copy because miekg/dns Msg.Pack() mutates EDNS OPT fields
	// in place, which races when concurrent DNS clients share *D.Msg.
	rawQuery, err := msg.Copy().Pack()
	if err != nil {
		return nil, err
	}
	rawResp, err := srv.QueryDNSRaw(ctx, rawQuery)
	if err != nil {
		return nil, err
	}
	var responseMsg D.Msg
	if err = responseMsg.Unpack(rawResp); err != nil {
		return nil, err
	}
	responseMsg.Id = msg.Id
	return &responseMsg, nil
}

func (t *Tailscale) isReady() bool {
	t.mu.Lock()
	r := t.ready && !t.closed
	t.mu.Unlock()
	return r
}

func (t *Tailscale) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

func (t *Tailscale) IsL3Protocol(metadata *C.Metadata) bool {
	return true
}

func (t *Tailscale) teardown() {
	t.teardownOnce.Do(func() {
		defer close(t.teardownDone)

		t.mu.Lock()
		t.closed = true
		t.retired = true
		t.ready = false
		t.netStack = nil
		t.activated = false
		unreg := t.dnsUnregister
		t.dnsUnregister = nil
		if unreg != nil {
			unreg()
		}
		unregisterActiveTailscale(t)
		watchCancel := t.watchCancel
		t.watchCancel = nil
		if t.resetTimer != nil {
			t.resetTimer.Stop()
			t.resetTimer = nil
		}
		t.resetPending = false
		startDone := t.startDone
		var srv *tsnet.Server
		if startDone == nil {
			// No in-flight startServer goroutine; claim t.server now.
			srv = t.server
			t.server = nil
		}
		readyCh := t.readyCh
		t.readyCh = nil
		t.mu.Unlock()

		if watchCancel != nil {
			watchCancel()
		}
		t.cancel()
		if readyCh != nil {
			select {
			case <-readyCh:
			default:
				close(readyCh)
			}
		}
		t.closeAllTrackedSysConns(false)
		if startDone != nil {
			<-startDone
			// Wait until startServer finishes before claiming t.server so we
			// never race with abortStart() closing the same *tsnet.Server twice.
			t.mu.Lock()
			srv = t.server
			t.server = nil
			t.mu.Unlock()
		}
		if srv != nil {
			t.closeErr = srv.Close()
		}
	})
	<-t.teardownDone
}

// closeForHandoff tears down this instance cleanly while the caller already
// holds the canonical stateDirSlot mutex (so it must not re-acquire slot.mu).
func (t *Tailscale) closeForHandoff() {
	t.teardown()
}

func (t *Tailscale) Close() error {
	t.teardown()
	releaseStateLease(t.stateDirKey, t)
	return t.closeErr
}
