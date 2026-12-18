package iosmem

import (
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"

	"github.com/metacubex/cpu"
	"github.com/metacubex/mihomo/component/memory"
)

const (
	// DefaultJetsamCeilingBytes is the internal peak target (38 MiB) inside the
	// 50 MB (47.68 MiB) iOS NetworkExtension Jetsam ceiling.
	DefaultJetsamCeilingBytes int64 = 38 << 20

	// DefaultPayloadBudgetBytes is the aggregate active payload/buffer admission
	// cap across TCP/QUIC/UDP/PacketFlow queues inside NE.
	DefaultPayloadBudgetBytes int64 = 10 << 20

	// DefaultGoMemLimitBytes is the baseline Go soft memory limit in NE.
	DefaultGoMemLimitBytes int64 = 28 << 20

	// DefaultGoGCPercent is the baseline GOGC in NE.
	DefaultGoGCPercent = 25
)

type PressureLevel int32

const (
	PressureNormal   PressureLevel = 0
	PressureWarning  PressureLevel = 1
	PressureCritical PressureLevel = 2
)

type GateStats struct {
	UsedBytes     int64 `json:"used_bytes"`
	BudgetBytes   int64 `json:"budget_bytes"`
	PeakBytes     int64 `json:"peak_bytes"`
	Drops         int64 `json:"drops"`
	AcquiredCount int64 `json:"acquired_count"`
}

// AdmissionGate is a lock-free pre-allocation aggregate byte-admission controller.
type AdmissionGate struct {
	used          atomic.Int64
	budget        atomic.Int64
	peak          atomic.Int64
	drops         atomic.Int64
	acquiredCount atomic.Int64
}

func NewAdmissionGate(budgetBytes int64) *AdmissionGate {
	g := &AdmissionGate{}
	g.budget.Store(budgetBytes)
	return g
}

func (g *AdmissionGate) SetBudget(budgetBytes int64) {
	if budgetBytes < 0 {
		budgetBytes = 0
	}
	g.budget.Store(budgetBytes)
}

func (g *AdmissionGate) Budget() int64 {
	return g.budget.Load()
}

func (g *AdmissionGate) Used() int64 {
	return g.used.Load()
}

// TryAcquire reserves n bytes if used+n <= budget. A zero or negative n succeeds
// without mutating counters. A zero budget disables admission (always rejects positive n).
func (g *AdmissionGate) TryAcquire(n int64) bool {
	if n <= 0 {
		return true
	}
	for {
		cur := g.used.Load()
		budget := g.budget.Load()
		next := cur + n
		if next > budget || next < cur {
			g.drops.Add(1)
			return false
		}
		if g.used.CompareAndSwap(cur, next) {
			g.acquiredCount.Add(1)
			for {
				p := g.peak.Load()
				if next <= p || g.peak.CompareAndSwap(p, next) {
					break
				}
			}
			return true
		}
	}
}

// Release returns n bytes previously acquired via TryAcquire.
func (g *AdmissionGate) Release(n int64) {
	if n <= 0 {
		return
	}
	for {
		cur := g.used.Load()
		next := cur - n
		if next < 0 {
			next = 0
		}
		if g.used.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (g *AdmissionGate) Stats() GateStats {
	return GateStats{
		UsedBytes:     g.used.Load(),
		BudgetBytes:   g.budget.Load(),
		PeakBytes:     g.peak.Load(),
		Drops:         g.drops.Load(),
		AcquiredCount: g.acquiredCount.Load(),
	}
}

func (g *AdmissionGate) ResetStats() {
	g.peak.Store(g.used.Load())
	g.drops.Store(0)
	g.acquiredCount.Store(0)
}

type MemorySnapshot struct {
	PhysFootprint   uint64        `json:"phys_footprint"`
	AvailableBytes  uint64        `json:"available_bytes"`
	HeapInuse       uint64        `json:"heap_inuse"`
	HeapAlloc       uint64        `json:"heap_alloc"`
	Goroutines      int           `json:"goroutines"`
	AdmissionUsed   int64         `json:"admission_used"`
	AdmissionBudget int64         `json:"admission_budget"`
	AdmissionDrops  int64         `json:"admission_drops"`
	MemoryLimit     int64         `json:"memory_limit"`
	GCPercent       int           `json:"gc_percent"`
	PressureLevel   PressureLevel `json:"pressure_level"`
	ThermalState    int           `json:"thermal_state"`
	LowPowerMode    bool          `json:"low_power_mode"`
	HasAES          bool          `json:"has_aes"`
	HasPMULL        bool          `json:"has_pmull"`
	HasSHA2         bool          `json:"has_sha2"`
	HasSHA512       bool          `json:"has_sha512"`
}

type shedHookEntry struct {
	id uint64
	fn func(PressureLevel)
}

type Governor struct {
	gate *AdmissionGate

	mu           sync.Mutex
	baseLimit    int64
	baseGC       int
	baseBudget   int64
	curLimit     int64
	curGC        int
	pressure     PressureLevel
	thermalState int
	lowPower     bool
	configured   bool
	nextHookID   uint64
	hooks        []shedHookEntry
}

var (
	DefaultGate     = NewAdmissionGate(DefaultPayloadBudgetBytes)
	DefaultGovernor = NewGovernor(DefaultGate)
)

func NewGovernor(gate *AdmissionGate) *Governor {
	if gate == nil {
		gate = NewAdmissionGate(DefaultPayloadBudgetBytes)
	}
	return &Governor{
		gate:       gate,
		baseLimit:  DefaultGoMemLimitBytes,
		baseGC:     DefaultGoGCPercent,
		baseBudget: gate.Budget(),
		curLimit:   DefaultGoMemLimitBytes,
		curGC:      DefaultGoGCPercent,
	}
}

// Configure sets baseline Go GC/memory limits and applies them immediately.
// It preserves the immutable configured baseBudget so repeated Configure calls
// while under Low Power Mode or memory pressure never shrink the budget geometrically.
func (g *Governor) Configure(memLimitBytes int64, gcPercent int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if memLimitBytes > 0 {
		g.baseLimit = memLimitBytes
	}
	if gcPercent > 0 {
		g.baseGC = gcPercent
	}
	if g.baseBudget <= 0 {
		g.baseBudget = DefaultPayloadBudgetBytes
	}
	g.configured = true
	g.applyTierLocked()
}

// SetBaseBudget updates the immutable normal-tier admission budget and re-applies
// the active pressure/thermal scaling factor from that base.
func (g *Governor) SetBaseBudget(budgetBytes int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if budgetBytes <= 0 {
		budgetBytes = DefaultPayloadBudgetBytes
	}
	g.baseBudget = budgetBytes
	if g.configured {
		g.applyTierLocked()
	} else {
		g.gate.SetBudget(budgetBytes)
	}
}

func (g *Governor) RegisterShedHook(fn func(PressureLevel)) func() {
	if fn == nil {
		return func() {}
	}
	g.mu.Lock()
	g.nextHookID++
	id := g.nextHookID
	g.hooks = append(g.hooks, shedHookEntry{id: id, fn: fn})
	g.mu.Unlock()

	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		for i, h := range g.hooks {
			if h.id == id {
				g.hooks = append(g.hooks[:i], g.hooks[i+1:]...)
				return
			}
		}
	}
}

func (g *Governor) OnMemoryPressure(level PressureLevel) {
	g.mu.Lock()
	g.pressure = level
	if g.configured {
		g.applyTierLocked()
	}
	g.mu.Unlock()

	if level >= PressureWarning {
		g.Shed(level)
	}
}

func (g *Governor) OnThermalPower(thermalState int, lowPowerMode bool) {
	g.mu.Lock()
	g.thermalState = thermalState
	g.lowPower = lowPowerMode
	if g.configured {
		g.applyTierLocked()
	}
	g.mu.Unlock()
}

func (g *Governor) applyTierLocked() {
	limit := g.baseLimit
	gc := g.baseGC
	budget := g.baseBudget
	if budget <= 0 {
		budget = DefaultPayloadBudgetBytes
	}

	switch g.pressure {
	case PressureWarning:
		limit = min(limit, 22<<20)
		gc = min(gc, 15)
		budget = budget / 2
	case PressureCritical:
		limit = min(limit, 16<<20)
		gc = min(gc, 10)
		budget = budget / 4
	default:
		if g.lowPower || g.thermalState >= 2 { // NSProcessInfoThermalStateSerious = 2
			limit = min(limit, 24<<20)
			gc = min(gc, 20)
			budget = (budget * 3) / 4
		}
	}

	if budget < 1<<20 {
		budget = 1 << 20
	}
	g.gate.SetBudget(budget)
	if limit > 0 {
		debug.SetMemoryLimit(limit)
		g.curLimit = limit
	}
	if gc > 0 {
		debug.SetGCPercent(gc)
		g.curGC = gc
	}
}

// Shed runs registered cache/pool eviction hooks and returns unused pages to
// the OS via a single debug.FreeOSMemory() call (avoiding double-GC).
func (g *Governor) Shed(level PressureLevel) {
	g.mu.Lock()
	hooks := make([]func(PressureLevel), len(g.hooks))
	for i, h := range g.hooks {
		hooks[i] = h.fn
	}
	g.mu.Unlock()

	for _, fn := range hooks {
		fn(level)
	}
	// debug.FreeOSMemory() already performs a full GC followed by aggressive
	// page scavenging (madvise MADV_FREE/MADV_DONTNEED); do not call runtime.GC() before it.
	debug.FreeOSMemory()
}

func (g *Governor) Snapshot() MemorySnapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	var phys uint64
	if info, err := memory.GetMemoryInfo(0); err == nil && info != nil {
		phys = info.RSS
	}
	avail := memory.AvailableMemory()
	gs := g.gate.Stats()

	g.mu.Lock()
	snap := MemorySnapshot{
		PhysFootprint:   phys,
		AvailableBytes:  avail,
		HeapInuse:       ms.HeapInuse,
		HeapAlloc:       ms.HeapAlloc,
		Goroutines:      runtime.NumGoroutine(),
		AdmissionUsed:   gs.UsedBytes,
		AdmissionBudget: gs.BudgetBytes,
		AdmissionDrops:  gs.Drops,
		MemoryLimit:     g.curLimit,
		GCPercent:       g.curGC,
		PressureLevel:   g.pressure,
		ThermalState:    g.thermalState,
		LowPowerMode:    g.lowPower,
		HasAES:          cpu.ARM64.HasAES,
		HasPMULL:        cpu.ARM64.HasPMULL,
		HasSHA2:         cpu.ARM64.HasSHA2,
		HasSHA512:       cpu.ARM64.HasSHA512,
	}
	g.mu.Unlock()
	return snap
}
