package statistic

import (
	"os"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/xsync"
	"github.com/metacubex/mihomo/component/memory"
)

var DefaultManager *Manager

func init() {
	DefaultManager = newManager(time.Second)
	if networkExtension {
		// Embedded providers read Total and ConnCount on demand. They do not
		// serve the desktop rate stream, so avoid its per-byte updates and ticker.
		DefaultManager.disableSampler = true
		return
	}
	go DefaultManager.handle()
}

func newManager(sampleInterval time.Duration) *Manager {
	if sampleInterval <= 0 {
		sampleInterval = time.Second
	}
	return &Manager{
		uploadTemp:     atomic.NewInt64(0),
		downloadTemp:   atomic.NewInt64(0),
		uploadBlip:     atomic.NewInt64(0),
		downloadBlip:   atomic.NewInt64(0),
		uploadTotal:    atomic.NewInt64(0),
		downloadTotal:  atomic.NewInt64(0),
		pid:            int32(os.Getpid()),
		wakeCh:         make(chan struct{}, 1),
		sampleInterval: sampleInterval,
	}
}

type Manager struct {
	connections xsync.Map[string, Tracker]
	observer    atomic.Pointer[func(FlowSnapshot, bool)]

	// Pad hot upload/download atomic counters to 128-byte cache lines
	// (Apple Silicon arm64 = 128 B, x86_64 = 64 B) to avoid false sharing
	// between concurrent TX and RX paths.
	_             [128]byte
	uploadTemp    atomic.Int64
	uploadTotal   atomic.Int64
	_             [128]byte
	downloadTemp  atomic.Int64
	downloadTotal atomic.Int64
	_             [128]byte

	uploadBlip     atomic.Int64
	downloadBlip   atomic.Int64
	memory         atomic.Uint64
	active         atomic.Bool
	disableSampler bool
	wakeCh         chan struct{}
	stopCh         chan struct{}
	sampleInterval time.Duration
	pid            int32
}

func (m *Manager) Join(c Tracker) {
	m.connections.Store(c.ID(), c)
	if observe := m.observer.Load(); observe != nil {
		(*observe)(SnapshotFlow(c), true)
	}
}

func (m *Manager) Leave(c Tracker) {
	if tracker, ok := m.connections.LoadAndDelete(c.ID()); ok {
		if observe := m.observer.Load(); observe != nil {
			(*observe)(SnapshotFlow(tracker), false)
		}
	}
}

func (m *Manager) Get(id string) (c Tracker) {
	if value, ok := m.connections.Load(id); ok {
		c = value
	}
	return
}

func (m *Manager) Range(f func(c Tracker) bool) {
	m.connections.Range(func(key string, value Tracker) bool {
		return f(value)
	})
}

func (m *Manager) ensureSamplerRunning() {
	if m.disableSampler || m.wakeCh == nil {
		return
	}
	if !m.active.Load() && m.active.CompareAndSwap(false, true) {
		select {
		case m.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (m *Manager) PushUploaded(size int64) {
	if size == 0 {
		return
	}
	m.uploadTotal.Add(size)
	if m.disableSampler {
		return
	}
	m.uploadTemp.Add(size)
	m.ensureSamplerRunning()
}

func (m *Manager) PushDownloaded(size int64) {
	if size == 0 {
		return
	}
	m.downloadTotal.Add(size)
	if m.disableSampler {
		return
	}
	m.downloadTemp.Add(size)
	m.ensureSamplerRunning()
}

// ConnCount returns the current number of active tracked connections in O(1)
// without allocating a full Snapshot slice.
func (m *Manager) ConnCount() int {
	return m.connections.Size()
}

// Now reports sampled rates. The default manager in Network Extension
// builds skips rate sampling. Use Total for cumulative byte counters.
func (m *Manager) Now() (up int64, down int64) {
	return m.uploadBlip.Load(), m.downloadBlip.Load()
}

func (m *Manager) Total() (up, down int64) {
	return m.uploadTotal.Load(), m.downloadTotal.Load()
}

func (m *Manager) Memory() uint64 {
	m.updateMemory()
	return m.memory.Load()
}

func (m *Manager) Snapshot() *Snapshot {
	var connections []*TrackerInfo
	if n := m.connections.Size(); n > 0 {
		connections = make([]*TrackerInfo, 0, n)
	}
	m.Range(func(c Tracker) bool {
		connections = append(connections, c.Info())
		return true
	})
	if len(connections) == 0 {
		connections = nil
	}
	return &Snapshot{
		UploadTotal:   m.uploadTotal.Load(),
		DownloadTotal: m.downloadTotal.Load(),
		Connections:   connections,
		Memory:        m.memory.Load(),
	}
}

func (m *Manager) updateMemory() {
	stat, err := memory.GetMemoryInfo(m.pid)
	if err != nil {
		return
	}
	m.memory.Store(stat.RSS)
}

func (m *Manager) ResetStatistic() {
	m.uploadTemp.Store(0)
	m.uploadBlip.Store(0)
	m.uploadTotal.Store(0)
	m.downloadTemp.Store(0)
	m.downloadBlip.Store(0)
	m.downloadTotal.Store(0)
}

func (m *Manager) handle() {
	interval := m.sampleInterval
	if interval <= 0 {
		interval = time.Second
	}

	for {
		select {
		case <-m.stopCh:
			return
		case <-m.wakeCh:
		}

		ticker := time.NewTicker(interval)
	sampleLoop:
		for {
			select {
			case <-m.stopCh:
				ticker.Stop()
				return
			case <-ticker.C:
				up := m.uploadTemp.Swap(0)
				down := m.downloadTemp.Swap(0)
				m.uploadBlip.Store(up)
				m.downloadBlip.Store(down)
				if up == 0 && down == 0 {
					m.active.Store(false)
					if m.uploadTemp.Load() != 0 || m.downloadTemp.Load() != 0 {
						if m.active.CompareAndSwap(false, true) {
							continue
						}
					}
					break sampleLoop
				}
			}
		}
		ticker.Stop()
	}
}

type Snapshot struct {
	DownloadTotal int64          `json:"downloadTotal"`
	UploadTotal   int64          `json:"uploadTotal"`
	Connections   []*TrackerInfo `json:"connections"`
	Memory        uint64         `json:"memory"`
}
