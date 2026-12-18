//go:build ios && !cgo

package memory

import "runtime"

// GetMemoryInfo falls back to Go runtime heap metrics when built with CGO_ENABLED=0.
func GetMemoryInfo(_ int32) (*MemoryInfoStat, error) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return &MemoryInfoStat{
		RSS: ms.HeapInuse + ms.StackInuse,
		VMS: ms.Sys,
	}, nil
}

func AvailableMemory() uint64 {
	return 0
}
