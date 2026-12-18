//go:build with_gvisor && !no_tailscale

package provider

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

func TestProxyProviderTailscaleAtomicCommitAndHashNotPersistedOnConflict(t *testing.T) {
	tmp := t.TempDir()
	origHome := C.Path.HomeDir()
	C.SetHomeDir(tmp)
	t.Cleanup(func() { C.SetHomeDir(origHome) })

	// 1. Reserve top-level Tailscale state-dir (matching executor.ApplyConfig order).
	topTS, err := outbound.NewTailscale(outbound.TailscaleOption{
		Name:     "ts-top",
		StateDir: "shared-dir",
	})
	require.NoError(t, err)
	topProxy := adapter.NewProxy(topTS)
	outbound.ActivateProxies(map[string]C.Proxy{"ts-top": topProxy}, nil)
	defer func() {
		outbound.ActivateProxies(nil, map[string]C.Proxy{"ts-top": topProxy})
		_ = topTS.Close()
	}()

	// 2. InlineProvider colliding with top-level state-dir MUST fail Initial() and clear proxies.
	inlineHC := NewHealthCheck(nil, "", 0, 0, false, nil)
	inlineProv, err := NewInlineProvider("inline-collide", []map[string]any{
		{
			"name":      "ts-inline",
			"type":      "tailscale",
			"state-dir": "shared-dir",
		},
	}, func(buf []byte) ([]C.Proxy, error) {
		ts, e := outbound.NewTailscale(outbound.TailscaleOption{
			BasicOption: outbound.BasicOption{ProviderName: "inline-collide", FromProvider: true},
			Name:        "ts-inline",
			StateDir:    "shared-dir",
		})
		if e != nil {
			return nil, e
		}
		return []C.Proxy{adapter.NewProxy(ts)}, nil
	}, inlineHC)
	require.NoError(t, err)
	defer inlineProv.Close()
	require.Error(t, inlineProv.Initial())
	require.Empty(t, inlineProv.Proxies())

	// 3. ProxySetProvider update colliding with top-level MUST be rejected by Fetcher.onCommit
	// WITHOUT advancing Fetcher.hash or writing the rejected file.
	cachePath := filepath.Join(tmp, "prov.yaml")
	veh := resource.NewFileVehicle(cachePath)
	hc := NewHealthCheck(nil, "", 0, 0, false, nil)
	prov, err := NewProxySetProvider("prov-set", 0, nil, func(buf []byte) ([]C.Proxy, error) {
		ts, e := outbound.NewTailscale(outbound.TailscaleOption{
			BasicOption: outbound.BasicOption{ProviderName: "prov-set", FromProvider: true},
			Name:        "ts-prov",
			StateDir:    "shared-dir",
		})
		if e != nil {
			return nil, e
		}
		return []C.Proxy{adapter.NewProxy(ts)}, nil
	}, veh, hc)
	require.NoError(t, err)
	defer prov.Close()

	payload := []byte("proxies:\n  - name: ts-prov\n")
	_, _, err = prov.Fetcher.SideUpdate(payload)
	require.Error(t, err, "colliding provider payload must be rejected before hash commit")
	require.Empty(t, prov.Proxies())

	// 4. Once top-level releases ownership, retrying the EXACT SAME payload MUST
	// succeed (proving Fetcher did not persist the rejected payload's hash).
	outbound.ActivateProxies(nil, map[string]C.Proxy{"ts-top": topProxy})
	_ = topTS.Close()

	_, same, err := prov.Fetcher.SideUpdate(payload)
	require.NoError(t, err)
	require.False(t, same, "rejected payload hash must not have been recorded")
	require.Len(t, prov.Proxies(), 1)
}

type failWriteVehicle struct {
	P.Vehicle
	path string
	data []byte
}

func (v *failWriteVehicle) Read(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
	return v.data, utils.MakeHash(v.data), nil
}
func (v *failWriteVehicle) Path() string            { return v.path }
func (v *failWriteVehicle) Type() P.VehicleType     { return P.HTTP }
func (v *failWriteVehicle) Write(data []byte) error { return errors.New("disk full") }
func (v *failWriteVehicle) Proxy() string           { return "" }
func (v *failWriteVehicle) Url() string             { return "http://example.invalid/prov.yaml" }

func TestProxyProviderInitialWriteFailureDoesNotSelfCollide(t *testing.T) {
	tmp := t.TempDir()
	origHome := C.Path.HomeDir()
	C.SetHomeDir(tmp)
	t.Cleanup(func() { C.SetHomeDir(origHome) })

	veh := &failWriteVehicle{
		path: filepath.Join(tmp, "nonexistent-cache.yaml"),
		data: []byte("proxies:\n  - name: ts-write-fail\n"),
	}
	hc := NewHealthCheck(nil, "", 0, 0, false, nil)
	prov, err := NewProxySetProvider("prov-write-fail", 0, nil, func(buf []byte) ([]C.Proxy, error) {
		ts, e := outbound.NewTailscale(outbound.TailscaleOption{
			BasicOption: outbound.BasicOption{ProviderName: "prov-write-fail", FromProvider: true},
			Name:        "ts-write-fail",
			StateDir:    "write-fail-state",
		})
		if e != nil {
			return nil, e
		}
		return []C.Proxy{adapter.NewProxy(ts)}, nil
	}, veh, hc)
	require.NoError(t, err)
	defer prov.Close()

	// Initial() fails on vehicle.Write AFTER onCommit succeeded.
	// Fallback handling must NOT re-commit prov.Proxies() against itself and clear it.
	err = prov.Initial()
	require.Error(t, err)
	require.Len(t, prov.Proxies(), 1, "committed proxies must not be cleared by fallback self-collision")
}
