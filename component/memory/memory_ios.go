//go:build ios && cgo

package memory

/*
#include <mach/mach.h>
#include <os/proc.h>
#include <stddef.h>
#include <stdint.h>

static int mihomo_ios_task_vm_info(uint64_t *phys_footprint, uint64_t *virtual_size) {
	task_vm_info_data_t info;
	mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
	kern_return_t kr = task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count);
	if (kr != KERN_SUCCESS) {
		return (int)kr;
	}
	size_t returned_bytes = (size_t)count * sizeof(integer_t);
	size_t needed_bytes = offsetof(task_vm_info_data_t, phys_footprint) + sizeof(info.phys_footprint);
	if (returned_bytes < needed_bytes) {
		return (int)KERN_FAILURE;
	}
	*phys_footprint = (uint64_t)info.phys_footprint;
	*virtual_size = (uint64_t)info.virtual_size;
	return 0;
}

static uint64_t mihomo_ios_available_memory(void) {
	return (uint64_t)os_proc_available_memory();
}
*/
import "C"
import "fmt"

// GetMemoryInfo returns Mach task_vm_info.phys_footprint (the exact Jetsam
// accounting metric on iOS) as RSS and virtual_size as VMS.
func GetMemoryInfo(_ int32) (*MemoryInfoStat, error) {
	var phys, vms C.uint64_t
	if kr := C.mihomo_ios_task_vm_info(&phys, &vms); kr != 0 {
		return nil, fmt.Errorf("task_info(TASK_VM_INFO) failed: %d", int(kr))
	}
	return &MemoryInfoStat{
		RSS: uint64(phys),
		VMS: uint64(vms),
	}, nil
}

// AvailableMemory returns the remaining bytes before iOS Jetsam termination via
// os_proc_available_memory() (public iOS 13+ API).
func AvailableMemory() uint64 {
	return uint64(C.mihomo_ios_available_memory())
}
