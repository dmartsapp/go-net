//go:build !linux

package netlink

import (
	"errors"
	"fmt"
	"runtime"
	"time"
)

// ReceiveTimeout is how long a socket waits for the kernel's answer.
const ReceiveTimeout = 5 * time.Second

// errNoNetlink is the error of every socket operation on a system without
// netlink. It wraps errors.ErrUnsupported.
var errNoNetlink = fmt.Errorf("netlink exists only on Linux, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

// Conn is a netlink socket; on this system there are none.
type Conn struct{}

// Dial fails: netlink exists only on Linux.
func Dial(int) (*Conn, error) { return nil, errNoNetlink }

// Close does nothing.
func (c *Conn) Close() error { return nil }

// Execute fails: netlink exists only on Linux.
func (c *Conn) Execute(Request) ([]Message, error) { return nil, errNoNetlink }

// Pipeline fails: netlink exists only on Linux.
func (c *Conn) Pipeline(reqs []Request, _ int) ([]error, error) {
	return make([]error, len(reqs)), errNoNetlink
}

// Execute fails: netlink exists only on Linux.
func Execute(int, Request) ([]Message, error) { return nil, errNoNetlink }

// GenlFamily fails: netlink exists only on Linux.
func GenlFamily(string, uint8) (Genl, error) { return Genl{}, errNoNetlink }

// Do fails: netlink exists only on Linux.
func (g Genl) Do(uint8, bool, []byte) ([][]Attr, error) { return nil, errNoNetlink }
