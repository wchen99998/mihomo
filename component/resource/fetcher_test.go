package resource

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

type countingVehicle struct {
	path      string
	reads     atomic.Int32
	failRead  atomic.Bool
	failWrite atomic.Bool
	payload   []byte
}

func (v *countingVehicle) Read(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
	v.reads.Add(1)
	if v.failRead.Load() {
		return nil, utils.HashType{}, errors.New("simulated network error")
	}
	return v.payload, utils.MakeHash(v.payload), nil
}
func (v *countingVehicle) Path() string        { return v.path }
func (v *countingVehicle) Type() P.VehicleType { return P.HTTP }
func (v *countingVehicle) Write(data []byte) error {
	if v.failWrite.Load() {
		return errors.New("simulated write error")
	}
	return os.WriteFile(v.path, data, 0o600)
}
func (v *countingVehicle) Proxy() string { return "" }
func (v *countingVehicle) Url() string   { return "http://example.invalid/test.yaml" }

func TestFetcherPullLoop_NoDuplicateRefreshAfterOverdueForceUpdate(t *testing.T) {
	tmp := t.TempDir()
	cachePath := filepath.Join(tmp, "provider.yaml")
	require.NoError(t, os.WriteFile(cachePath, []byte("v1"), 0o600))
	// Make cached file 2 hours stale (simulating laptop sleep / restart).
	staleTime := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(cachePath, staleTime, staleTime))

	veh := &countingVehicle{path: cachePath, payload: []byte("v2")}
	interval := 350 * time.Millisecond
	f := NewFetcher("overdue-test", interval, veh, nil, func(b []byte) (string, error) {
		return string(b), nil
	}, nil)
	defer f.Close()

	_, err := f.Initial()
	require.NoError(t, err)

	// Wait for forceUpdate to complete, then verify NO immediate duplicate 2nd fetch happens
	// during the first half of the interval.
	require.Eventually(t, func() bool {
		return veh.reads.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)

	time.Sleep(180 * time.Millisecond)
	require.Equal(t, int32(1), veh.reads.Load(), "overdue cache forceUpdate must not trigger an immediate duplicate refresh")

	// After the full interval elapses, the next scheduled refresh should occur.
	require.Eventually(t, func() bool {
		return veh.reads.Load() >= 2
	}, 2*time.Second, 20*time.Millisecond)
}

func TestFetcherPullLoop_FailedForceUpdateHonorsBackoff(t *testing.T) {
	tmp := t.TempDir()
	cachePath := filepath.Join(tmp, "provider-fail.yaml")
	require.NoError(t, os.WriteFile(cachePath, []byte("v1"), 0o600))
	staleTime := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(cachePath, staleTime, staleTime))

	veh := &countingVehicle{path: cachePath, payload: []byte("v2")}
	veh.failRead.Store(true)

	f := NewFetcher("overdue-fail-test", 30*time.Second, veh, nil, func(b []byte) (string, error) {
		return string(b), nil
	}, nil)
	defer f.Close()

	_, err := f.Initial()
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return veh.reads.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)

	// Backoff after 1 failure is ~10s; must NOT tight-loop immediately with negative initialInterval.
	time.Sleep(150 * time.Millisecond)
	require.Equal(t, int32(1), veh.reads.Load(), "failed forceUpdate must honor backoff instead of firing immediately")
}

func TestFetcherPullLoop_FailedWriteDuringForceUpdateIncrementsBackoff(t *testing.T) {
	tmp := t.TempDir()
	cachePath := filepath.Join(tmp, "provider-write-fail.yaml")
	require.NoError(t, os.WriteFile(cachePath, []byte("v1"), 0o600))
	staleTime := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(cachePath, staleTime, staleTime))

	veh := &countingVehicle{path: cachePath, payload: []byte("v2")}
	veh.failWrite.Store(true)

	f := NewFetcher("overdue-write-fail-test", 10*time.Minute, veh, nil, func(b []byte) (string, error) {
		return string(b), nil
	}, nil)
	defer f.Close()

	_, err := f.Initial()
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		return veh.reads.Load() == 1
	}, 2*time.Second, 10*time.Millisecond)

	// Failed vehicle.Write must increment backoff (not reset it to 0).
	require.Eventually(t, func() bool {
		return f.backoff.Attempt() >= 1
	}, 2*time.Second, 10*time.Millisecond, "failed cache Write must increment backoff attempt count")
}
