package iface

import (
	"sync"
	"sync/atomic"
)

// NetworkChangeCallback is invoked when the host network or default route
// interface changes (e.g. TUN monitor update or interface-name patch).
// defaultInterface is the new default interface name, or empty when lost/unknown.
type NetworkChangeCallback func(defaultInterface string, reason string)

type networkChangeEvent struct {
	defaultInterface string
	reason           string
}

var (
	networkChangeID  atomic.Uint64
	networkChangeMu  sync.RWMutex
	networkChangeCBs = map[uint64]NetworkChangeCallback{}

	networkChangeQueueMu sync.Mutex
	networkChangeQueue   []networkChangeEvent
	networkChangeRunning bool
)

// RegisterNetworkChangeCallback registers cb to be invoked on network change
// events and returns an unregister function.
func RegisterNetworkChangeCallback(cb NetworkChangeCallback) func() {
	if cb == nil {
		return func() {}
	}
	id := networkChangeID.Add(1)
	networkChangeMu.Lock()
	networkChangeCBs[id] = cb
	networkChangeMu.Unlock()
	return func() {
		networkChangeMu.Lock()
		delete(networkChangeCBs, id)
		networkChangeMu.Unlock()
	}
}

// NotifyNetworkChange enqueues a network-change notification and dispatches it
// to all registered callbacks in strict FIFO order so earlier route-up events
// cannot overtake later route-loss or TUN-close notifications.
func NotifyNetworkChange(defaultInterface string, reason string) {
	networkChangeQueueMu.Lock()
	networkChangeQueue = append(networkChangeQueue, networkChangeEvent{
		defaultInterface: defaultInterface,
		reason:           reason,
	})
	if !networkChangeRunning {
		networkChangeRunning = true
		go drainNetworkChangeQueue()
	}
	networkChangeQueueMu.Unlock()
}

func drainNetworkChangeQueue() {
	for {
		networkChangeQueueMu.Lock()
		if len(networkChangeQueue) == 0 {
			networkChangeRunning = false
			networkChangeQueueMu.Unlock()
			return
		}
		ev := networkChangeQueue[0]
		networkChangeQueue = networkChangeQueue[1:]
		if len(networkChangeQueue) == 0 {
			networkChangeQueue = nil
		}
		networkChangeQueueMu.Unlock()

		networkChangeMu.RLock()
		cbs := make([]NetworkChangeCallback, 0, len(networkChangeCBs))
		for _, cb := range networkChangeCBs {
			cbs = append(cbs, cb)
		}
		networkChangeMu.RUnlock()

		for _, cb := range cbs {
			cb(ev.defaultInterface, ev.reason)
		}
	}
}
