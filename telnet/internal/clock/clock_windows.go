package clock

import (
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll") // a KnownDLL: always the system's own
	qpc      = kernel32.NewProc("QueryPerformanceCounter")
	qpcFreq  = query(kernel32.NewProc("QueryPerformanceFrequency"))
)

func query(proc *syscall.LazyProc) int64 {
	if proc.Find() != nil {
		return 0
	}
	var v int64
	if r, _, _ := syscall.SyscallN(proc.Addr(), uintptr(unsafe.Pointer(&v))); r == 0 { //nolint:gosec // G103: a pointer to a local, for the call to fill
		return 0
	}
	return v
}

// Now reads the clock. Go's own clock moves in steps of up to a millisecond on
// Windows, too coarse for a round trip on the same network, so this reads the
// performance counter instead.
func Now() time.Duration {
	if qpcFreq <= 0 {
		return time.Since(epoch)
	}
	c, f := query(qpc), qpcFreq
	return time.Duration(c/f)*time.Second + time.Duration(c%f)*time.Second/time.Duration(f)
}
