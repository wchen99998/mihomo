package iface

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNotifyNetworkChange_StrictFIFOOrder(t *testing.T) {
	const total = 100
	var (
		mu       sync.Mutex
		received []string
		done     = make(chan struct{})
	)

	unreg := RegisterNetworkChangeCallback(func(defaultInterface, reason string) {
		mu.Lock()
		received = append(received, defaultInterface+":"+reason)
		if len(received) == total {
			close(done)
		}
		mu.Unlock()
	})
	defer unreg()

	for i := 0; i < total; i++ {
		ifName := "en0"
		if i == total-1 {
			ifName = ""
		}
		NotifyNetworkChange(ifName, strconv.Itoa(i))
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for network change callbacks")
	}

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, received, total)
	for i := 0; i < total; i++ {
		ifName := "en0"
		if i == total-1 {
			ifName = ""
		}
		require.Equal(t, ifName+":"+strconv.Itoa(i), received[i])
	}
}
