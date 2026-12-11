//go:build linux

// Package testns runs a test in a network namespace of its own.
package testns

import (
	"os"
	"runtime"
	"syscall"
	"testing"

	"github.com/dmartsapp/go-net/iface"
)

// Enter puts the calling goroutine in a new network namespace for the rest of
// the test, with its loopback up, or skips the test when the process may not
// make one: it needs root, or root in a user namespace (unshare -r -n go test).
// The goroutine must make its kernel calls itself: other goroutines stay in
// this machine's network.
func Enter(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root, or root in a user namespace (unshare -r -n go test ./...)")
	}
	runtime.LockOSThread() // never unlocked: the thread exits with the goroutine
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		t.Fatalf("a network namespace: %v", err)
	}
	if err := iface.SetUpAsRoot("lo", true); err != nil {
		t.Fatalf("loopback up: %v", err)
	}
}
