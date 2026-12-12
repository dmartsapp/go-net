//go:build !linux

package netlink

import (
	"errors"
	"fmt"
	"runtime"
	"time"
)

// ReceiveTimeout (5 seconds) bounds each read of a socket's answer. A request
// whose answer does not arrive in that time fails with an error that wraps
// syscall.EAGAIN; the most common cause is a change sent with [Execute]
// without [FlagAck], which the kernel does not answer when it works. A long
// dump is not cut short: the limit applies to each read, not the whole answer.
//
// Here, off Linux, there are no sockets to wait on; the constant is kept so code that uses it builds everywhere.
const ReceiveTimeout = 5 * time.Second

// errNoNetlink is the error of every socket operation on a system without
// netlink. It wraps errors.ErrUnsupported.
var errNoNetlink = fmt.Errorf("netlink exists only on Linux, not on %s: %w", runtime.GOOS, errors.ErrUnsupported)

// Conn is a netlink socket of one protocol, opened with [Dial], for programs
// that send many requests: it saves a socket per request, and [Conn.Pipeline]
// needs it. Close it when done.
//
// A Conn is not safe for use by several goroutines at once: each request
// reads the socket until its own answer, so two at once would take each
// other's messages. Give each goroutine its own Conn.
//
// Off Linux there are no netlink sockets: Dial always fails.
type Conn struct{}

// Dial opens a netlink socket of protocol ([Route], [Generic], [Netfilter] or
// another NETLINK_* number), bound to an address the kernel picks, with
// close-on-exec set and reads bounded by [ReceiveTimeout]. Opening a socket
// needs no privilege.
//
// It fails, with an error that wraps the syscall error, for a protocol the
// kernel does not have (syscall.EPROTONOSUPPORT) or when the process is out
// of file descriptors (syscall.EMFILE).
//
// Off Linux it always fails, with an error that wraps errors.ErrUnsupported.
func Dial(protocol int) (*Conn, error) { return nil, errNoNetlink }

// Close closes the socket. Call it once: a second call returns
// syscall.EBADF, and the descriptor number may by then belong to another
// file. A Conn cannot be used after Close.
//
// Off Linux there is no socket and it returns nil.
func (c *Conn) Close() error { return nil }

// Execute sends one request on the socket and returns the messages that
// answer it, in the order the kernel sent them:
//
//   - a dump ([FlagDump]): one message per object, read until the kernel says
//     the dump is done; an empty table gives none;
//   - a get of one object: that one message;
//   - a change with [FlagAck]: no messages and a nil error once the kernel
//     confirms it;
//   - a change without FlagAck: the kernel sends nothing when it works, so
//     Execute fails after [ReceiveTimeout] with syscall.EAGAIN. Always set
//     FlagAck on changes.
//
// [FlagRequest] is added to r.Flags; r is not changed. Messages left over
// from an earlier request that timed out are skipped by their sequence
// number.
//
// A request the kernel refuses returns its errno as a bare syscall.Errno
// (EEXIST, ENOENT, EPERM, EINVAL, ...) and no messages. A failure of the
// socket itself (send, receive, timeout) wraps the syscall error.
//
// Off Linux it always fails, with an error that wraps errors.ErrUnsupported.
func (c *Conn) Execute(r Request) ([]Message, error) { return nil, errNoNetlink }

// Pipeline sends many change requests on the socket without waiting for each
// answer, and returns each one's result: a program changing thousands of
// objects every few seconds does it on one socket in a few round trips.
//
// It sends window requests, reads their acknowledgements (in any order),
// then sends the next window, and so on. [FlagAck] is added to each request
// (the slice is not changed). A window under 1 means 32. A larger window
// means fewer round trips, but every answer of a window waits in the socket's
// receive buffer until it is read: a window too large for the buffer
// (net.core.rmem_default) loses answers, and the read fails with
// syscall.ENOBUFS. 32 is safe with any buffer.
//
// The first result has one entry per request, in the order of reqs: nil for
// a request the kernel acknowledged, its syscall.Errno for one it refused.
// One refused request does not stop the others. Requests are meant to be
// changes: any data a request's answer carries (as a get's would) is dropped.
//
// The second result is an error of the socket itself (send, receive, or
// [ReceiveTimeout]). When it is not nil, the entries of requests not yet
// answered are nil but their outcome is not known, and the Conn should be
// closed.
//
// Off Linux it returns a nil entry for each request and an error that wraps errors.ErrUnsupported.
func (c *Conn) Pipeline(reqs []Request, window int) ([]error, error) {
	return make([]error, len(reqs)), errNoNetlink
}

// Execute opens a socket of protocol, sends r on it as [Conn.Execute] does,
// and closes it: the simplest way to send one request. It is safe for
// concurrent use, since each call has its own socket. Errors are those of
// [Dial] and [Conn.Execute].
//
// Off Linux it always fails, with an error that wraps errors.ErrUnsupported.
func Execute(protocol int, r Request) ([]Message, error) { return nil, errNoNetlink }

// GenlFamily asks the kernel's generic netlink controller for the family
// called name ("IPVS", "wireguard", "nl80211", ...) and returns its id, with
// version kept as the version of the family's commands that [Genl.Do] will
// send. The lookup needs no privilege. It opens and closes a socket of its
// own, so it is safe for concurrent use.
//
// The family's kernel module must be loaded: if it is not, the error wraps
// syscall.ENOENT (load it with modprobe, or let the first use of the feature
// load it). Errors are prefixed with "generic netlink family <name>: ".
//
// Off Linux it always fails, with an error that wraps errors.ErrUnsupported.
func GenlFamily(name string, version uint8) (Genl, error) { return Genl{}, errNoNetlink }

// Do sends the family's command cmd with attrs (attributes built with
// [AppendAttr] and [AppendNested]; nil for none) on a socket of its own, and
// returns the attributes of each message of the answer, after the 4-byte
// generic header.
//
// With dump true the request asks for every object ([FlagDump]) and the
// result has one entry per object. With dump false it carries [FlagAck]: a
// command that changes something returns no entries and a nil error when it
// works, and one that answers with an object returns that object.
//
// A command the family refuses returns its errno as a bare syscall.Errno
// (EPERM without CAP_NET_ADMIN for most changes). Do is safe for concurrent
// use.
//
// Off Linux it always fails, with an error that wraps errors.ErrUnsupported.
func (g Genl) Do(cmd uint8, dump bool, attrs []byte) ([][]Attr, error) { return nil, errNoNetlink }
