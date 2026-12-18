//go:build with_gvisor && !no_tailscale

package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/tailscale/derp/derpserver"
	"github.com/metacubex/tailscale/ipn/store/mem"
	"github.com/metacubex/tailscale/tailcfg"
	"github.com/metacubex/tailscale/tsnet"
	"github.com/metacubex/tailscale/tstest/integration/testcontrol"
	"github.com/metacubex/tailscale/types/key"
	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func withTempMihomoHome(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	orig := C.Path.HomeDir()
	C.SetHomeDir(tmp)
	t.Cleanup(func() {
		C.SetHomeDir(orig)
	})
	return tmp
}

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func TestTailscaleOptionValidation(t *testing.T) {
	home := withTempMihomoHome(t)

	t.Run("listen-port bounds", func(t *testing.T) {
		_, err := NewTailscale(TailscaleOption{Name: "ts", ListenPort: -1})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{Name: "ts", ListenPort: 65536})
		require.Error(t, err)
		tsOut, err := NewTailscale(TailscaleOption{Name: "ts", ListenPort: 41641})
		require.NoError(t, err)
		_ = tsOut.Close()
	})

	t.Run("relay-server-port and static endpoints", func(t *testing.T) {
		_, err := NewTailscale(TailscaleOption{Name: "ts", RelayServerPort: intPtr(-1)})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{Name: "ts", RelayServerPort: intPtr(70000)})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{Name: "ts", RelayServerStaticEndpoints: []string{"not-an-addr"}})
		require.Error(t, err)
		tsOut, err := NewTailscale(TailscaleOption{
			Name:                       "ts",
			RelayServerPort:            intPtr(40000),
			RelayServerStaticEndpoints: []string{"1.2.3.4:40000"},
		})
		require.NoError(t, err)
		_ = tsOut.Close()
	})

	t.Run("mem-store requires ephemeral", func(t *testing.T) {
		_, err := NewTailscale(TailscaleOption{Name: "ts", MemStore: boolPtr(true), Ephemeral: false})
		require.Error(t, err)

		tsOut, err := NewTailscale(TailscaleOption{Name: "ts", MemStore: boolPtr(true), Ephemeral: true})
		require.NoError(t, err)
		require.True(t, tsOut.useMemStore)
		require.Empty(t, tsOut.option.StateDir)
		require.Empty(t, tsOut.StateDirKey())
		_ = tsOut.Close()

		// Ephemeral without state-dir auto-enables mem-store.
		tsAuto, err := NewTailscale(TailscaleOption{Name: "ts-eph", Ephemeral: true})
		require.NoError(t, err)
		require.True(t, tsAuto.useMemStore)
		require.Empty(t, tsAuto.StateDirKey())
		_ = tsAuto.Close()
	})

	t.Run("credentials exclusivity and file safety", func(t *testing.T) {
		keyPath := filepath.Join(home, "ts.key")
		require.NoError(t, os.WriteFile(keyPath, []byte("tskey-auth-secret\n"), 0o600))

		_, err := NewTailscale(TailscaleOption{Name: "ts", AuthKey: "a", AuthKeyFile: "ts.key"})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{Name: "ts", AuthKeyFile: "../outside.key"})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{Name: "ts", AuthKey: "file:../outside.key"})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{Name: "ts", AuthKey: "k", ClientSecret: "cs", AdvertiseTags: []string{"tag:a"}})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{Name: "ts", ClientSecret: "cs"})
		require.Error(t, err) // missing advertise-tags
		_, err = NewTailscale(TailscaleOption{Name: "ts", ClientID: "cid", AdvertiseTags: []string{"tag:a"}})
		require.Error(t, err) // missing id-token or audience
		_, err = NewTailscale(TailscaleOption{Name: "ts", ClientID: "cid", IDToken: "tok", Audience: "aud", AdvertiseTags: []string{"tag:a"}})
		require.Error(t, err) // both set
		_, err = NewTailscale(TailscaleOption{Name: "ts", IDToken: "tok", AdvertiseTags: []string{"tag:a"}})
		require.Error(t, err) // missing client-id
		_, err = NewTailscale(TailscaleOption{Name: "ts", AuthKey: "tskey-client-secret"})
		require.Error(t, err) // OAuth client secret via auth-key requires advertise-tags

		// Provider-supplied proxies cannot read local credential files (even with empty ProviderName).
		_, err = NewTailscale(TailscaleOption{
			BasicOption: BasicOption{ProviderName: "remote-provider", FromProvider: true},
			Name:        "ts-prov-file",
			AuthKeyFile: "ts.key",
		})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{
			BasicOption: BasicOption{FromProvider: true},
			Name:        "ts-prov-empty-name",
			AuthKeyFile: "ts.key",
		})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{
			BasicOption: BasicOption{ProviderName: "remote-provider", FromProvider: true},
			Name:        "ts-prov-ref",
			AuthKey:     "file:ts.key",
		})
		require.Error(t, err)

		// Symlink inside HomeDir pointing outside HomeDir MUST be rejected.
		if runtime.GOOS != "windows" {
			outsideDir := t.TempDir()
			outsideKey := filepath.Join(outsideDir, "secret.key")
			require.NoError(t, os.WriteFile(outsideKey, []byte("tskey-outside\n"), 0o600))
			escapeLink := filepath.Join(home, "escape.key")
			require.NoError(t, os.Symlink(outsideKey, escapeLink))
			_, err = NewTailscale(TailscaleOption{Name: "ts-escape-1", AuthKeyFile: "escape.key"})
			require.Error(t, err)
			_, err = NewTailscale(TailscaleOption{Name: "ts-escape-2", AuthKey: "file:escape.key"})
			require.Error(t, err)
		}

		tsFile, err := NewTailscale(TailscaleOption{Name: "ts-file", AuthKeyFile: "ts.key"})
		require.NoError(t, err)
		_ = tsFile.Close()

		tsWIF, err := NewTailscale(TailscaleOption{
			Name:          "ts-wif",
			ClientID:      "cid",
			Audience:      "https://example.com",
			AdvertiseTags: []string{"tag:mihomo"},
		})
		require.NoError(t, err)
		_ = tsWIF.Close()
	})

	t.Run("exit-node auto strictness", func(t *testing.T) {
		_, err := NewTailscale(TailscaleOption{Name: "ts", ExitNode: "auto:"})
		require.Error(t, err)
		_, err = NewTailscale(TailscaleOption{Name: "ts", ExitNode: "auto:us"})
		require.Error(t, err)
		tsAny, err := NewTailscale(TailscaleOption{Name: "ts-any", ExitNode: "auto:any"})
		require.NoError(t, err)
		_ = tsAny.Close()
	})

	t.Run("default state-dir isolation and canonical symlink key", func(t *testing.T) {
		ts1, err := NewTailscale(TailscaleOption{Name: "ts-one"})
		require.NoError(t, err)
		defer ts1.Close()
		ts2, err := NewTailscale(TailscaleOption{Name: "ts-two"})
		require.NoError(t, err)
		defer ts2.Close()
		require.NotEqual(t, ts1.StateDirKey(), ts2.StateDirKey())

		realDir := filepath.Join(home, "real-ts")
		require.NoError(t, os.MkdirAll(realDir, 0o700))
		linkDir := filepath.Join(home, "link-ts")
		require.NoError(t, os.Symlink(realDir, linkDir))

		tsReal, err := NewTailscale(TailscaleOption{Name: "ts-real", StateDir: "real-ts"})
		require.NoError(t, err)
		defer tsReal.Close()
		tsLink, err := NewTailscale(TailscaleOption{Name: "ts-link", StateDir: "link-ts"})
		require.NoError(t, err)
		defer tsLink.Close()
		require.Equal(t, tsReal.StateDirKey(), tsLink.StateDirKey())
	})
}

type fakeGonetPacketConn struct {
	net.PacketConn
	mu                sync.Mutex
	readDeadlineCalls int
	lastReadDeadline  time.Time
	deadlineCalls     int
	lastDeadline      time.Time
	failNext          error
}

func (f *fakeGonetPacketConn) ReadWithBuffer(getBuffer func(sizeHint int) []byte) (int, error) {
	return 0, nil
}
func (f *fakeGonetPacketConn) ReadFromWithBuffer(getBuffer func(sizeHint int) []byte) (int, net.Addr, error) {
	return 0, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, nil
}
func (f *fakeGonetPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(100, 64, 0, 1), Port: 12345}
}
func (f *fakeGonetPacketConn) Close() error { return nil }
func (f *fakeGonetPacketConn) SetReadDeadline(t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return err
	}
	f.readDeadlineCalls++
	f.lastReadDeadline = t
	return nil
}
func (f *fakeGonetPacketConn) SetDeadline(t time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return err
	}
	f.deadlineCalls++
	f.lastDeadline = t
	return nil
}

func TestTailscaleDeadlineCoalescingPacketConn(t *testing.T) {
	base := &fakeGonetPacketConn{}
	wrapped := &deadlineCoalescingPacketConn{gonetPacketConn: base}

	// Verify wrapped preserves both ipstackConn and withBufferPacketConn.
	_, isIPStack := any(wrapped).(ipstackConn)
	require.True(t, isIPStack)
	_, isWithBuf := any(wrapped).(interface {
		ReadFromWithBuffer(func(int) []byte) (int, net.Addr, error)
	})
	require.True(t, isWithBuf)

	t0 := time.Now().Add(60 * time.Second)
	require.NoError(t, wrapped.SetReadDeadline(t0))
	require.Equal(t, 1, base.readDeadlineCalls)

	// Small forward extension (< 1s) while previous deadline is unexpired is coalesced.
	require.NoError(t, wrapped.SetReadDeadline(t0.Add(200*time.Millisecond)))
	require.Equal(t, 1, base.readDeadlineCalls)

	// Forward extension >= 1s is forwarded.
	t1 := t0.Add(1500 * time.Millisecond)
	require.NoError(t, wrapped.SetReadDeadline(t1))
	require.Equal(t, 2, base.readDeadlineCalls)

	// Earlier deadline MUST ALWAYS be forwarded.
	earlier := t0.Add(-5 * time.Second)
	require.NoError(t, wrapped.SetReadDeadline(earlier))
	require.Equal(t, 3, base.readDeadlineCalls)

	// Already-expired deadline followed <1s later by a future deadline MUST NOT be coalesced!
	expired := time.Now().Add(-100 * time.Millisecond)
	require.NoError(t, wrapped.SetReadDeadline(expired))
	require.Equal(t, 4, base.readDeadlineCalls)
	recovered := time.Now().Add(300 * time.Millisecond) // < 1s after expired!
	require.NoError(t, wrapped.SetReadDeadline(recovered))
	require.Equal(t, 5, base.readDeadlineCalls, "future deadline after expired deadline must not be coalesced")

	// Underlying error must NOT advance cached deadline.
	base.failNext = errors.New("simulated failure")
	tFail := recovered.Add(5 * time.Second)
	require.Error(t, wrapped.SetReadDeadline(tFail))
	require.NoError(t, wrapped.SetReadDeadline(tFail))
	require.Equal(t, 6, base.readDeadlineCalls)

	// Zero reset MUST ALWAYS be forwarded.
	require.NoError(t, wrapped.SetReadDeadline(time.Time{}))
	require.Equal(t, 7, base.readDeadlineCalls)

	// SetDeadline MUST ALWAYS be forwarded.
	require.NoError(t, wrapped.SetDeadline(t0))
	require.Equal(t, 1, base.deadlineCalls)

	// Concurrent mixed SetReadDeadline + SetDeadline under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if (id+j)%2 == 0 {
					_ = wrapped.SetReadDeadline(time.Now().Add(time.Duration(j) * 50 * time.Millisecond))
				} else {
					_ = wrapped.SetDeadline(time.Now().Add(time.Duration(j) * 100 * time.Millisecond))
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestTailscaleTransactionalDNSRegistration(t *testing.T) {
	withTempMihomoHome(t)
	name := "ts-transactional-dns"
	bd := &blockingDialer{started: make(chan struct{})}

	live, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{DialerForAPI: bd},
		Name:        name,
		ControlURL:  "http://127.0.0.1:19998",
		Ephemeral:   true,
	})
	require.NoError(t, err)
	defer live.Close()

	// Constructor must NOT register DNS globally.
	q1 := new(D.Msg)
	q1.SetQuestion("before-activate.ts.net.", D.TypeA)
	client := dns.NewResolver(dns.Config{
		Main: []dns.NameServer{{Net: "tailscale", Addr: name}},
	}).Resolver
	_, err = client.ExchangeContext(context.Background(), q1)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not provide Tailscale DNS")

	// Activate registers live instance.
	live.Activate()

	// Simulate failed config parse creating another Tailscale with the SAME name
	// that is NEVER activated and gets closed / GC'd.
	discarded, err := NewTailscale(TailscaleOption{Name: name, Ephemeral: true})
	require.NoError(t, err)
	require.NoError(t, discarded.Close())
	runtime.GC()

	// Live instance's DNS registration must remain untouched (error should be
	// context deadline/canceled from trying to start live, NOT "does not provide").
	q2 := new(D.Msg)
	q2.SetQuestion("while-active.ts.net.", D.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = client.ExchangeContext(ctx, q2)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "does not provide Tailscale DNS")

	// Deactivate unregisters live cleanly.
	live.Deactivate()
	q3 := new(D.Msg)
	q3.SetQuestion("after-deactivate.ts.net.", D.TypeA)
	_, err = client.ExchangeContext(context.Background(), q3)
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not provide Tailscale DNS")
}

func TestTailscaleRuntimeDialerProxyCycleGuard(t *testing.T) {
	withTempMihomoHome(t)
	tsOut, err := NewTailscale(TailscaleOption{Name: "ts-cycle", Ephemeral: true})
	require.NoError(t, err)
	defer tsOut.Close()

	// Simulate a call re-entering the same Tailscale outbound via a dialer-proxy group.
	ctx := withTailscaleVisited(context.Background(), tsOut)
	meta := &C.Metadata{DstIP: netip.MustParseAddr("100.64.0.2"), DstPort: 80}
	_, err = tsOut.DialContext(ctx, meta)
	require.ErrorIs(t, err, errTailscaleDialerProxyCycle)

	_, err = tsOut.ListenPacketContext(ctx, meta)
	require.ErrorIs(t, err, errTailscaleDialerProxyCycle)
}

type blockingDialer struct {
	started chan struct{}
	once    sync.Once
}

func (b *blockingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	return nil, ctx.Err()
}

func (b *blockingDialer) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	return net.ListenPacket(network, address)
}

func TestTailscaleCloseWhileDialBlocked(t *testing.T) {
	withTempMihomoHome(t)
	bd := &blockingDialer{started: make(chan struct{})}
	tsOut, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{DialerForAPI: bd},
		Name:        "ts-close-blocked",
		ControlURL:  "http://127.0.0.1:19999",
		Ephemeral:   true,
	})
	require.NoError(t, err)

	dialDone := make(chan error, 1)
	go func() {
		_, err := tsOut.DialContext(context.Background(), &C.Metadata{
			DstIP:   netip.MustParseAddr("100.64.0.2"),
			DstPort: 80,
		})
		dialDone <- err
	}()

	select {
	case <-bd.started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SystemDialer to be invoked")
	}

	closeStart := time.Now()
	require.NoError(t, tsOut.Close())
	require.Less(t, time.Since(closeStart), 5*time.Second)

	select {
	case err := <-dialDone:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("DialContext did not unblock after Close()")
	}
}

type mockCloseConn struct {
	net.Conn
	closed atomic.Bool
}

func (m *mockCloseConn) Close() error {
	m.closed.Store(true)
	return nil
}

func TestTailscaleTrackedSysConns_GenerationAndClose(t *testing.T) {
	withTempMihomoHome(t)
	tsOut, err := NewTailscale(TailscaleOption{Name: "ts-track", Ephemeral: true})
	require.NoError(t, err)
	defer tsOut.Close()

	gen0 := tsOut.netGen.Load()
	c1 := &mockCloseConn{}
	tracked, ok := tsOut.registerSysConn(gen0, c1)
	require.True(t, ok)
	require.NotNil(t, tracked)

	// Advance generation and detach c1 atomically under sysConnMu; stale gen0 conn is rejected.
	tsOut.closeAllTrackedSysConns(true)
	require.True(t, c1.closed.Load())
	cStale := &mockCloseConn{}
	_, ok = tsOut.registerSysConn(gen0, cStale)
	require.False(t, ok)
	require.True(t, cStale.closed.Load())
}

func TestTailscaleNoRecursiveDNSReset(t *testing.T) {
	withTempMihomoHome(t)
	tsOut, err := NewTailscale(TailscaleOption{Name: "ts-dns-no-loop", Ephemeral: true})
	require.NoError(t, err)
	defer tsOut.Close()

	// Calling ResetConnection on the outbound's dnsResolver must NOT infinitely recurse.
	done := make(chan struct{})
	go func() {
		tsOut.dnsResolver.ResetConnection()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("dnsResolver.ResetConnection() deadlocked or recursed")
	}
}

// --- Hermetic In-Process E2E Tailnet Harness ---

type localTailnet struct {
	control    *testcontrol.Server
	controlSrv *httptest.Server
	derpSrv    *derpserver.Server
	derpHTTP   *httptest.Server
	peer       *tsnet.Server
	peerIP4    netip.Addr
	peerKey    key.NodePublic
	peerID     tailcfg.StableNodeID
	tcpPort    uint16
	udpPort    uint16
}

func startLocalTailnet(t *testing.T) *localTailnet {
	t.Helper()
	t.Setenv("TS_NO_LOGS_NO_SUPPORT", "true")

	ds := derpserver.New(key.NewNode(), func(string, ...any) {})
	t.Cleanup(func() { _ = ds.Close() })

	derpHTTP := httptest.NewTLSServer(derpserver.Handler(ds))
	t.Cleanup(derpHTTP.Close)
	_, portStr, err := net.SplitHostPort(derpHTTP.Listener.Addr().String())
	require.NoError(t, err)
	derpPort, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	ctrl := &testcontrol.Server{
		Logf:             func(string, ...any) {},
		AllOnline:        true,
		AllNodesSameUser: true,
		MagicDNSDomain:   "test.ts.net",
		DNSConfig: &tailcfg.DNSConfig{
			Proxied: true,
			Domains: []string{"test.ts.net"},
		},
		DERPMap: &tailcfg.DERPMap{
			Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
				1: {
					RegionID:   1,
					RegionCode: "test",
					RegionName: "Test Region",
					Nodes: []*tailcfg.DERPNode{{
						Name:             "1a",
						RegionID:         1,
						HostName:         "127.0.0.1",
						IPv4:             "127.0.0.1",
						DERPPort:         derpPort,
						STUNPort:         -1,
						InsecureForTests: true,
					}},
				},
			},
		},
	}
	ctrlSrv := httptest.NewServer(ctrl)
	t.Cleanup(ctrlSrv.Close)

	peer := &tsnet.Server{
		Hostname:   "peer",
		ControlURL: ctrlSrv.URL,
		Ephemeral:  true,
		Store:      new(mem.Store),
		Logf:       func(string, ...any) {},
		UserLogf:   func(string, ...any) {},
	}
	t.Cleanup(func() { _ = peer.Close() })

	upCtx, upCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer upCancel()
	st, err := peer.Up(upCtx)
	require.NoError(t, err)
	require.NotEmpty(t, st.TailscaleIPs)

	var peerIP4 netip.Addr
	for _, ip := range st.TailscaleIPs {
		if ip.Is4() {
			peerIP4 = ip
			break
		}
	}
	require.True(t, peerIP4.IsValid(), "peer should have IPv4 Tailscale IP")

	// Add explicit MagicDNS ExtraRecord via synchronized AddDNSRecords so DNS tests are deterministic and race-free.
	ctrl.AddDNSRecords(tailcfg.DNSRecord{
		Name:  "peer.test.ts.net.",
		Type:  "A",
		Value: peerIP4.String(),
	})

	// Start TCP echo listener on peer.
	tcpLn, err := peer.Listen("tcp4", ":0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = tcpLn.Close() })
	_, tcpPortStr, err := net.SplitHostPort(tcpLn.Addr().String())
	require.NoError(t, err)
	tcpPort, err := strconv.Atoi(tcpPortStr)
	require.NoError(t, err)
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Start UDP echo listener on peer.
	udpPC, err := peer.ListenPacket("udp4", netip.AddrPortFrom(peerIP4, 0).String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = udpPC.Close() })
	_, udpPortStr, err := net.SplitHostPort(udpPC.LocalAddr().String())
	require.NoError(t, err)
	udpPort, err := strconv.Atoi(udpPortStr)
	require.NoError(t, err)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpPC.WriteTo(buf[:n], addr)
		}
	}()

	var peerKey key.NodePublic
	var peerID tailcfg.StableNodeID
	if st.Self != nil {
		peerKey = st.Self.PublicKey
		peerID = st.Self.ID
	}
	return &localTailnet{
		control:    ctrl,
		controlSrv: ctrlSrv,
		derpSrv:    ds,
		derpHTTP:   derpHTTP,
		peer:       peer,
		peerIP4:    peerIP4,
		peerKey:    peerKey,
		peerID:     peerID,
		tcpPort:    uint16(tcpPort),
		udpPort:    uint16(udpPort),
	}
}

type controllableDialer struct {
	failDials  atomic.Bool
	dialCount  atomic.Int32
	mu         sync.Mutex
	tcpConns   []net.Conn
	udpConns   []net.PacketConn
	baseDialer net.Dialer
}

func (d *controllableDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.dialCount.Add(1)
	if d.failDials.Load() {
		return nil, errors.New("simulated network outage")
	}
	c, err := d.baseDialer.DialContext(ctx, network, address)
	if err == nil {
		d.mu.Lock()
		d.tcpConns = append(d.tcpConns, c)
		d.mu.Unlock()
	}
	return c, err
}

func (d *controllableDialer) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	pc, err := net.ListenPacket(network, address)
	if err == nil {
		d.mu.Lock()
		d.udpConns = append(d.udpConns, pc)
		d.mu.Unlock()
	}
	return pc, err
}

func (d *controllableDialer) closeAllUDP() int {
	d.mu.Lock()
	conns := d.udpConns
	d.udpConns = nil
	d.mu.Unlock()
	for _, pc := range conns {
		_ = pc.Close()
	}
	return len(conns)
}

func verifyTCPEcho(t *testing.T, tsOut *Tailscale, meta *C.Metadata, payload string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := tsOut.DialContext(ctx, meta)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = conn.Write([]byte(payload))
	require.NoError(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, payload, string(got))
}

func TestTailscaleE2E_TCP_UDP_DNS_MagicDNS(t *testing.T) {
	withTempMihomoHome(t)
	tn := startLocalTailnet(t)

	tsOut, err := NewTailscale(TailscaleOption{
		Name:       "ts-e2e",
		Hostname:   "mihomo-client",
		ControlURL: tn.controlSrv.URL,
		Ephemeral:  true,
		UDP:        true,
	})
	require.NoError(t, err)
	tsOut.Activate()
	defer tsOut.Close()

	// 1. TCP echo by Tailscale IP.
	verifyTCPEcho(t, tsOut, &C.Metadata{
		DstIP:   tn.peerIP4,
		DstPort: tn.tcpPort,
	}, "hello-tailscale-tcp")

	// 2. TCP echo by MagicDNS FQDN & short name.
	verifyTCPEcho(t, tsOut, &C.Metadata{
		Host:    "peer.test.ts.net",
		DstPort: tn.tcpPort,
	}, "hello-magicdns-fqdn")

	// 3. UDP echo via direct netStack.ListenPacket + deadlineCoalescingPacketConn.
	udpCtx, udpCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer udpCancel()
	udpMeta := &C.Metadata{
		Host:    "peer.test.ts.net",
		DstPort: tn.udpPort,
	}
	pc, err := tsOut.ListenPacketContext(udpCtx, udpMeta)
	require.NoError(t, err)
	defer pc.Close()
	require.Equal(t, tn.peerIP4, udpMeta.DstIP)

	require.NoError(t, pc.SetReadDeadline(time.Now().Add(10*time.Second)))
	msg := []byte("hello-tailscale-udp")
	_, err = pc.WriteTo(msg, &net.UDPAddr{IP: tn.peerIP4.AsSlice(), Port: int(tn.udpPort)})
	require.NoError(t, err)
	buf := make([]byte, 256)
	n, _, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, msg, buf[:n])

	// 4. Raw DNS query via tailscaleDNSTransport (QueryDNSRaw) preserving TxID,
	// including concurrent calls sharing a single *D.Msg with EDNS0 OPT under -race.
	q := new(D.Msg)
	q.SetQuestion("peer.test.ts.net.", D.TypeA)
	q.SetEdns0(4096, true)
	q.Id = 0x4242

	var dnsWG sync.WaitGroup
	for i := 0; i < 8; i++ {
		dnsWG.Add(1)
		go func() {
			defer dnsWG.Done()
			resp, qErr := (tailscaleDNSTransport{tailscale: tsOut}).ExchangeContext(udpCtx, q)
			require.NoError(t, qErr)
			require.Equal(t, uint16(0x4242), resp.Id)
			require.NotEmpty(t, resp.Answer)
			aRec, ok := resp.Answer[0].(*D.A)
			require.True(t, ok)
			require.Equal(t, tn.peerIP4.String(), aRec.A.String())
		}()
	}
	dnsWG.Wait()
}

func TestTailscaleE2E_RetryAfterTransientStartupFailure(t *testing.T) {
	withTempMihomoHome(t)
	tn := startLocalTailnet(t)

	cd := &controllableDialer{}
	cd.failDials.Store(true)

	tsOut, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{DialerForAPI: cd},
		Name:        "ts-retry",
		Hostname:    "mihomo-retry",
		ControlURL:  tn.controlSrv.URL,
		Ephemeral:   true,
	})
	require.NoError(t, err)
	tsOut.Activate()
	defer tsOut.Close()

	// First dial fails while network is down (short timeout).
	failCtx, failCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	_, err = tsOut.DialContext(failCtx, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort})
	failCancel()
	require.Error(t, err)

	// Network recovers: ResetNetwork clears cooldown and triggers recovery.
	cd.failDials.Store(false)
	tsOut.ResetNetwork("network-restored")

	// Subsequent dial MUST succeed without recreating Tailscale outbound.
	verifyTCPEcho(t, tsOut, &C.Metadata{
		DstIP:   tn.peerIP4,
		DstPort: tn.tcpPort,
	}, "recovered-after-outage")
}

func TestTailscaleE2E_StateDirHandoffOnReload(t *testing.T) {
	withTempMihomoHome(t)
	tn := startLocalTailnet(t)

	tsA, err := NewTailscale(TailscaleOption{
		Name:       "ts-reload",
		Hostname:   "mihomo-reload",
		ControlURL: tn.controlSrv.URL,
		StateDir:   "shared-reload-state",
		UDP:        true,
	})
	require.NoError(t, err)
	tsA.Activate()

	// Start A and open a live TCP connection that stays open across reload.
	ctxA, cancelA := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelA()
	activeConn, err := tsA.DialContext(ctxA, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort})
	require.NoError(t, err)
	defer activeConn.Close()

	// Hot reload creates tsB sharing the exact same StateDir.
	tsB, err := NewTailscale(TailscaleOption{
		Name:       "ts-reload",
		Hostname:   "mihomo-reload",
		ControlURL: tn.controlSrv.URL,
		StateDir:   "shared-reload-state",
		UDP:        true,
	})
	require.NoError(t, err)
	tsA.Deactivate()
	tsB.Activate()
	defer tsB.Close()

	// Starting tsB synchronously closes tsA (exclusive StateDir handoff) and works cleanly.
	verifyTCPEcho(t, tsB, &C.Metadata{
		DstIP:   tn.peerIP4,
		DstPort: tn.tcpPort,
	}, "after-state-dir-handoff")
	require.True(t, tsA.isClosed(), "previous Tailscale instance sharing StateDir must be closed on handoff")
}

func TestTailscaleE2E_NetworkResetAndProxySwitch(t *testing.T) {
	withTempMihomoHome(t)
	tn := startLocalTailnet(t)

	cd := &controllableDialer{}
	tsOut, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{DialerForAPI: cd},
		Name:        "ts-netreset",
		Hostname:    "mihomo-netreset",
		ControlURL:  tn.controlSrv.URL,
		Ephemeral:   true,
	})
	require.NoError(t, err)
	tsOut.Activate()
	defer tsOut.Close()

	verifyTCPEcho(t, tsOut, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort}, "before-reset")
	dialsBefore := cd.dialCount.Load()

	// Trigger network reset (simulating interface switch / dialer-proxy switch).
	tsOut.ResetNetwork("test-proxy-switch")
	// Wait past debounce window so reset executes.
	time.Sleep(tailscaleResetDebounce + 300*time.Millisecond)

	// Traffic must recover cleanly over newly dialed connections.
	verifyTCPEcho(t, tsOut, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort}, "after-reset")
	require.Greater(t, cd.dialCount.Load(), dialsBefore, "ResetNetwork should cause fresh infra dials")
}

func TestTailscaleE2E_ProxyUDPDropRecovery(t *testing.T) {
	withTempMihomoHome(t)
	tn := startLocalTailnet(t)

	cd := &controllableDialer{}
	tsOut, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{DialerForAPI: cd},
		Name:        "ts-udp-drop",
		Hostname:    "mihomo-udp-drop",
		ControlURL:  tn.controlSrv.URL,
		Ephemeral:   true,
		UDP:         true,
	})
	require.NoError(t, err)
	tsOut.Activate()
	defer tsOut.Close()

	verifyTCPEcho(t, tsOut, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort}, "before-udp-drop")

	// Externally close magicsock's underlying UDP sockets (simulating proxy UDP idle timeout).
	closedCount := cd.closeAllUDP()
	require.GreaterOrEqual(t, closedCount, 1)

	// Give magicsock a moment to observe read error and rebind without killing wireguard-go's receive loop.
	time.Sleep(400 * time.Millisecond)

	// Subsequent traffic MUST continue working without restarting core!
	for i := range 3 {
		verifyTCPEcho(t, tsOut, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort}, fmt.Sprintf("after-udp-drop-%d", i))
	}
}

type testProxyWrapper struct {
	C.Proxy
	adapter C.ProxyAdapter
}

func (w testProxyWrapper) Adapter() C.ProxyAdapter { return w.adapter }
func (w testProxyWrapper) Name() string            { return w.adapter.Name() }
func (w testProxyWrapper) ProxyInfo() C.ProxyInfo  { return w.adapter.ProxyInfo() }

func TestTailscaleValidateStateDirs(t *testing.T) {
	home := withTempMihomoHome(t)
	realDir := filepath.Join(home, "shared-real")
	require.NoError(t, os.MkdirAll(realDir, 0o700))
	aliasDir := filepath.Join(home, "shared-alias")
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(realDir, aliasDir))
	}

	tsA, err := NewTailscale(TailscaleOption{Name: "ts-a", StateDir: "shared-real"})
	require.NoError(t, err)
	defer tsA.Close()
	tsB, err := NewTailscale(TailscaleOption{Name: "ts-b", StateDir: "shared-real"})
	require.NoError(t, err)
	defer tsB.Close()
	tsC, err := NewTailscale(TailscaleOption{Name: "ts-c", StateDir: "other-state"})
	require.NoError(t, err)
	defer tsC.Close()
	tsMem1, err := NewTailscale(TailscaleOption{Name: "ts-mem1", MemStore: boolPtr(true), Ephemeral: true})
	require.NoError(t, err)
	defer tsMem1.Close()
	tsMem2, err := NewTailscale(TailscaleOption{Name: "ts-mem2", MemStore: boolPtr(true), Ephemeral: true})
	require.NoError(t, err)
	defer tsMem2.Close()

	wrap := func(a C.ProxyAdapter) C.Proxy { return testProxyWrapper{adapter: a} }

	// Distinct state-dirs + multiple mem-store proxies are allowed.
	require.NoError(t, ValidateTailscaleStateDirs(map[string]C.Proxy{
		"ts-a":    wrap(tsA),
		"ts-c":    wrap(tsC),
		"ts-mem1": wrap(tsMem1),
		"ts-mem2": wrap(tsMem2),
	}))

	// Duplicate state-dir is rejected.
	require.Error(t, ValidateTailscaleStateDirs(map[string]C.Proxy{
		"ts-a": wrap(tsA),
		"ts-b": wrap(tsB),
	}))

	// Symlink-aliased state-dir is also rejected.
	if runtime.GOOS != "windows" {
		tsAlias, err := NewTailscale(TailscaleOption{Name: "ts-alias", StateDir: "shared-alias"})
		require.NoError(t, err)
		defer tsAlias.Close()
		require.Error(t, ValidateTailscaleStateDirs(map[string]C.Proxy{
			"ts-a":     wrap(tsA),
			"ts-alias": wrap(tsAlias),
		}))
	}
}

func TestTailscaleRetiredInstanceLeaseRejection(t *testing.T) {
	withTempMihomoHome(t)

	tsOld, err := NewTailscale(TailscaleOption{Name: "ts-retired", StateDir: "retired-state"})
	require.NoError(t, err)
	defer tsOld.Close()

	tsLive, err := NewTailscale(TailscaleOption{Name: "ts-retired", StateDir: "retired-state"})
	require.NoError(t, err)
	defer tsLive.Close()

	// Live instance holds the canonical state-dir lease.
	require.True(t, acquireStateLease(tsLive.StateDirKey(), tsLive, 0))
	tsLive.Activate()

	// Deactivate tsOld: it is now retired and MUST NOT acquire the lease or close tsLive.
	tsOld.Activate()
	tsOld.Deactivate()

	require.False(t, acquireStateLease(tsOld.StateDirKey(), tsOld, 0))
	require.False(t, tsLive.isClosed(), "retired instance must not close live replacement")

	_, _, err = tsOld.ensureRunning(context.Background())
	require.ErrorIs(t, err, errTailscaleRetired)
	require.False(t, tsLive.isClosed())
}

func TestTailscaleThreeWayStateDirHandoff(t *testing.T) {
	withTempMihomoHome(t)
	tn := startLocalTailnet(t)

	makeNode := func(hostname string) *Tailscale {
		tsOut, err := NewTailscale(TailscaleOption{
			Name:       "ts-3way",
			Hostname:   hostname,
			ControlURL: tn.controlSrv.URL,
			StateDir:   "three-way-state",
		})
		require.NoError(t, err)
		return tsOut
	}

	tsA := makeNode("mihomo-3way-a")
	tsB := makeNode("mihomo-3way-b")
	tsC := makeNode("mihomo-3way-c")
	defer tsA.Close()
	defer tsB.Close()
	defer tsC.Close()

	tsA.Activate()
	verifyTCPEcho(t, tsA, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort}, "owner-A")

	// Trigger concurrent handoff from A -> B and B -> C under -race.
	tsA.Deactivate()
	tsB.Activate()
	tsC.Activate()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _, _ = tsB.ensureRunning(ctx)
	}()
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _, _ = tsC.ensureRunning(ctx)
	}()
	wg.Wait()

	// Exactly one winner owns the canonical state-dir slot, and the losers are closed.
	slot := getStateDirSlot(tsC.StateDirKey())
	slot.mu.Lock()
	winner := slot.owner
	slot.mu.Unlock()
	require.NotNil(t, winner)
	require.True(t, tsA.isClosed(), "A must be closed after handoff")
	if winner == tsB {
		require.True(t, tsC.isClosed())
	} else {
		require.Equal(t, tsC, winner)
		require.True(t, tsB.isClosed())
	}
	verifyTCPEcho(t, winner, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort}, "winner-after-3way")
}

func TestTailscaleLiteralIPFamilyFilter(t *testing.T) {
	withTempMihomoHome(t)
	tsV4, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{IPVersion: C.IPv4Only},
		Name:        "ts-v4only",
		Ephemeral:   true,
	})
	require.NoError(t, err)
	defer tsV4.Close()

	_, err = tsV4.filterIPsForPrefer([]netip.Addr{netip.MustParseAddr("fd7a:115c:a1e0::1")})
	require.Error(t, err)
	got, err := tsV4.filterIPsForPrefer([]netip.Addr{netip.MustParseAddr("100.64.0.2")})
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("100.64.0.2")}, got)

	// ResolveUDP must reject IPv6 literal DstIP under ipv4-only.
	err = tsV4.ResolveUDP(context.Background(), &C.Metadata{DstIP: netip.MustParseAddr("fd7a:115c:a1e0::1")})
	require.Error(t, err)
}

func TestTailscaleE2E_ExitNodeReconciliation(t *testing.T) {
	withTempMihomoHome(t)
	tn := startLocalTailnet(t)
	require.NotEmpty(t, tn.peerID)

	// Start mihomo Tailscale outbound requesting "peer" as exit-node BEFORE peer advertises exit routes.
	tsOut, err := NewTailscale(TailscaleOption{
		Name:       "ts-exit",
		Hostname:   "mihomo-exit-client",
		ControlURL: tn.controlSrv.URL,
		Ephemeral:  true,
		ExitNode:   "peer",
	})
	require.NoError(t, err)
	tsOut.Activate()
	defer tsOut.Close()

	// Trigger startup while peer is NOT yet advertising exit routes: tsOut MUST
	// wait (not publish ready) because no eligible exit-node exists yet.
	preCtx, preCancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, err = tsOut.DialContext(preCtx, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort})
	preCancel()
	require.Error(t, err, "outbound must not become ready before requested exit-node advertises exit routes")
	require.False(t, tsOut.isReady())

	// Now peer begins advertising exit-node routes (0.0.0.0/0, ::/0).
	// testcontrol pushes updatePeerChanged; our v1.106.7 IPN watcher must reconcile ExitNodeStatus automatically.
	tn.control.SetSubnetRoutes(tn.peerKey, []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	})

	require.Eventually(t, func() bool {
		if !tsOut.isReady() {
			return false
		}
		tsOut.mu.Lock()
		srv := tsOut.server
		tsOut.mu.Unlock()
		if srv == nil {
			return false
		}
		lc, err := srv.LocalClient()
		if err != nil {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		st, err := lc.Status(ctx)
		if err != nil || st.ExitNodeStatus == nil {
			return false
		}
		return st.ExitNodeStatus.ID == tn.peerID && st.ExitNodeStatus.Online
	}, 15*time.Second, 200*time.Millisecond, "IPN watcher should reconcile ExitNodeStatus and become ready once peer advertises exit routes")

	verifyTCPEcho(t, tsOut, &C.Metadata{DstIP: tn.peerIP4, DstPort: tn.tcpPort}, "after-exit-reconcile")
}

func TestTailscaleValidateActiveStateDirsOnProviderRefresh(t *testing.T) {
	withTempMihomoHome(t)
	wrap := func(a C.ProxyAdapter) C.Proxy { return testProxyWrapper{adapter: a} }

	topLevel, err := NewTailscale(TailscaleOption{Name: "ts-top", StateDir: "top-state"})
	require.NoError(t, err)
	topLevel.Activate()
	defer topLevel.Close()

	provOld, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{ProviderName: "prov1", FromProvider: true},
		Name:        "ts-prov",
		StateDir:    "prov-state",
	})
	require.NoError(t, err)
	provOld.Activate()
	defer provOld.Close()

	// Refreshing provider's OWN state-dir (replacing provOld) is allowed.
	provNewOK, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{ProviderName: "prov1", FromProvider: true},
		Name:        "ts-prov",
		StateDir:    "prov-state",
	})
	require.NoError(t, err)
	defer provNewOK.Close()
	require.NoError(t, ValidateActiveTailscaleStateDirs([]C.Proxy{wrap(provNewOK)}, []C.Proxy{wrap(provOld)}))

	// Refreshing provider with a state-dir colliding with topLevel MUST be rejected.
	provCollide, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{ProviderName: "prov1", FromProvider: true},
		Name:        "ts-evil",
		StateDir:    "top-state",
	})
	require.NoError(t, err)
	defer provCollide.Close()
	require.Error(t, ValidateActiveTailscaleStateDirs([]C.Proxy{wrap(provCollide)}, []C.Proxy{wrap(provOld)}))
}

func TestTailscaleCommitProxyListConcurrentRace(t *testing.T) {
	withTempMihomoHome(t)
	wrap := func(a C.ProxyAdapter) C.Proxy { return testProxyWrapper{adapter: a} }

	const contenders = 16
	nodes := make([]*Tailscale, contenders)
	for i := range contenders {
		tsOut, err := NewTailscale(TailscaleOption{
			BasicOption: BasicOption{ProviderName: fmt.Sprintf("prov-%d", i), FromProvider: true},
			Name:        fmt.Sprintf("ts-race-%d", i),
			StateDir:    "contested-provider-state",
		})
		require.NoError(t, err)
		nodes[i] = tsOut
		defer tsOut.Close()
	}

	start := make(chan struct{})
	var wins atomic.Int32
	var errs atomic.Int32
	var wg sync.WaitGroup
	for i := range contenders {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			if err := CommitProxyList([]C.Proxy{wrap(nodes[idx])}, nil); err == nil {
				wins.Add(1)
			} else {
				errs.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	// Exactly ONE contender may win the contested state-dir; all others must fail and be retired.
	require.Equal(t, int32(1), wins.Load())
	require.Equal(t, int32(contenders-1), errs.Load())

	// Shared active instance in a rejected CommitProxyList must NOT be deactivated/retired.
	activeKeep, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{ProviderName: "prov-keep", FromProvider: true},
		Name:        "ts-keep",
		StateDir:    "keep-state",
	})
	require.NoError(t, err)
	defer activeKeep.Close()
	require.NoError(t, CommitProxyList([]C.Proxy{wrap(activeKeep)}, nil))

	unactivatedProv, err := NewTailscale(TailscaleOption{
		BasicOption: BasicOption{ProviderName: "prov-unact", FromProvider: true},
		Name:        "ts-unact",
		StateDir:    "contested-provider-state",
	})
	require.NoError(t, err)
	defer unactivatedProv.Close()

	// Unactivated provider instance must not start or acquire state-dir lease.
	_, _, err = unactivatedProv.ensureRunning(context.Background())
	require.ErrorIs(t, err, errTailscaleUnactivated)

	// Passing [activeKeep, unactivatedProv] fails due to unactivatedProv colliding with
	// contested-provider-state, but activeKeep MUST remain activated and not retired.
	require.Error(t, CommitProxyList([]C.Proxy{wrap(activeKeep), wrap(unactivatedProv)}, []C.Proxy{wrap(activeKeep)}))
	activeKeep.mu.Lock()
	require.True(t, activeKeep.activated)
	require.False(t, activeKeep.retired)
	activeKeep.mu.Unlock()
	unactivatedProv.mu.Lock()
	require.True(t, unactivatedProv.retired)
	unactivatedProv.mu.Unlock()
}

func TestTailscaleE2E_DualStackConcurrentFallback(t *testing.T) {
	withTempMihomoHome(t)
	tn := startLocalTailnet(t)

	tsOut, err := NewTailscale(TailscaleOption{
		Name:       "ts-dualstack",
		Hostname:   "mihomo-dualstack",
		ControlURL: tn.controlSrv.URL,
		Ephemeral:  true,
	})
	require.NoError(t, err)
	tsOut.Activate()
	defer tsOut.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	srv, ns, err := tsOut.ensureRunning(ctx)
	require.NoError(t, err)

	src4, err := selectTailscaleSrcIP(srv, tn.peerIP4)
	require.NoError(t, err)

	// Target 1 is an unreachable peer port (fails and returns (*gonet.TCPConn)(nil), err);
	// Target 2 is the live TCP echo listener. Must succeed without typed-nil panic in
	// BOTH staggered and tcp-concurrent modes.
	targets := []tailscaleDialTarget{
		{src: src4, dst: netip.AddrPortFrom(tn.peerIP4, 1)},
		{src: src4, dst: netip.AddrPortFrom(tn.peerIP4, tn.tcpPort)},
	}

	origConcurrent := dialer.GetTcpConcurrent()
	defer dialer.SetTcpConcurrent(origConcurrent)

	for _, concurrent := range []bool{false, true} {
		dialer.SetTcpConcurrent(concurrent)
		conn, dialErr := tsOut.dialTailscaleTargets(ctx, ns, targets)
		require.NoError(t, dialErr, "tcp-concurrent=%v", concurrent)
		require.NotNil(t, conn)
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		payload := fmt.Sprintf("dualstack-ok-%v", concurrent)
		_, err = conn.Write([]byte(payload))
		require.NoError(t, err)
		got := make([]byte, len(payload))
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.Equal(t, payload, string(got))
		require.NoError(t, conn.Close())
	}
	// Give async loser drain goroutines time to run so any typed-nil panic would trigger under -race.
	time.Sleep(100 * time.Millisecond)
}
