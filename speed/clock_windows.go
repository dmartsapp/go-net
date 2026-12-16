//go:build windows

package speed

import (
	"syscall"
	"time"
	"unsafe"
)

var (
	qpc       = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceCounter")
	qpf       = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryPerformanceFrequency")
	qpcFreq   int64
	clockBase = time.Now()
)

func init() {
	if qpf.Find() != nil || qpc.Find() != nil {
		return
	}
	var f int64
	if r, _, _ := qpf.Call(uintptr(unsafe.Pointer(&f))); r != 0 && f > 0 { //nolint:gosec // G103: a pointer to a local, for the call to fill
		qpcFreq = f
	}
}

// fineNow reads the performance counter, in nanoseconds.
func fineNow() int64 {
	if qpcFreq == 0 {
		return int64(time.Since(clockBase))
	}
	var c int64
	_, _, _ = qpc.Call(uintptr(unsafe.Pointer(&c))) //nolint:gosec // G103: a pointer to a local, for the call to fill
	// c*1e9 would overflow after about 15 minutes of a 10 MHz counter.
	return c/qpcFreq*int64(time.Second) + c%qpcFreq*int64(time.Second)/qpcFreq
}
