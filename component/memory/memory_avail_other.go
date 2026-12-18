//go:build !ios

package memory

// AvailableMemory returns remaining process memory headroom when supported by the OS (iOS).
func AvailableMemory() uint64 {
	return 0
}
