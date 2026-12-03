package ping

import (
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	qpc      = kernel32.NewProc("QueryPerformanceCounter")
	qpcFreq  = query(kernel32.NewProc("QueryPerformanceFrequency"))
)

func query(proc *windows.LazyProc) int64 {
	if proc.Find() != nil {
		return 0
	}
	var v int64
	if r, _, _ := syscall.SyscallN(proc.Addr(), uintptr(unsafe.Pointer(&v))); r == 0 {
		return 0
	}
	return v
}

// ticks reads a monotonic clock, for round-trip times. Go's clock moves in
// steps of up to a millisecond on Windows, too coarse for a ping on the same
// network, so this reads the performance counter instead.
func ticks() time.Duration {
	if qpcFreq <= 0 {
		return time.Since(epoch)
	}
	c, f := query(qpc), qpcFreq
	return time.Duration(c/f)*time.Second + time.Duration(c%f)*time.Second/time.Duration(f)
}
