//go:build arm64 && ios

package cpu

// osInit enables ARMv8 Crypto & Atomic extensions on iOS arm64.
// Stock Go's internal/cpu/cpu_arm64_darwin.go excludes ios (!ios) and falls
// through to an empty cpu_arm64_other.go, leaving AES-GCM and SHA-256 on slow
// pure-Go software implementations. Every iOS 17+/26+ arm64 device (A13+ and
// Apple Silicon Simulator) provides these ARMv8.0-8.4 instructions in hardware.
func osInit() {
	ARM64.HasAES = true
	ARM64.HasPMULL = true
	ARM64.HasSHA1 = true
	ARM64.HasSHA2 = true
	ARM64.HasSHA512 = true
	ARM64.HasSHA3 = true
	ARM64.HasCRC32 = true
	ARM64.HasATOMICS = true
}
