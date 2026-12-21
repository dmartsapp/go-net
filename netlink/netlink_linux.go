//go:build linux

package netlink

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var seq atomic.Uint32

func init() { seq.Store(uint32(time.Now().UnixNano())) } //nolint:gosec // G115: the low bits, as a starting sequence number

// ReceiveTimeout (5 seconds) bounds each read of a socket's answer. A request
// whose answer does not arrive in that time fails with an error that wraps
// syscall.EAGAIN; the most common cause is a change sent with [Execute]
// without [FlagAck], which the kernel does not answer when it works. A long
// dump is not cut short: the limit applies to each read, not the whole answer.
const ReceiveTimeout = 5 * time.Second

// Conn is a netlink socket of one protocol, opened with [Dial], for programs
// that send many requests: it saves a socket per request, and [Conn.Pipeline]
// needs it. Close it when done.
//
// A Conn is not safe for use by several goroutines at once: each request
// reads the socket until its own answer, so two at once would take each
// other's messages. Give each goroutine its own Conn.
type Conn struct {
	fd int
}

// Dial opens a netlink socket of protocol ([Route], [Generic], [Netfilter] or
// another NETLINK_* number), bound to an address the kernel picks, with
// close-on-exec set and reads bounded by [ReceiveTimeout]. Opening a socket
// needs no privilege.
//
// It fails, with an error that wraps the syscall error, for a protocol the
// kernel does not have (syscall.EPROTONOSUPPORT) or when the process is out
// of file descriptors (syscall.EMFILE).
func Dial(protocol int) (*Conn, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, protocol)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("netlink: %w", err)
	}
	tv := syscall.NsecToTimeval(int64(ReceiveTimeout))
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return &Conn{fd: fd}, nil
}

// Close closes the socket. Call it once: a second call returns
// syscall.EBADF, and the descriptor number may by then belong to another
// file. A Conn cannot be used after Close.
func (c *Conn) Close() error { return syscall.Close(c.fd) }

func (c *Conn) send(r Request) (uint32, error) {
	s := seq.Add(1)
	msg := make([]byte, syscall.NLMSG_HDRLEN, syscall.NLMSG_HDRLEN+len(r.Body))
	msg = append(msg, r.Body...)
	Native.PutUint32(msg[0:4], uint32(len(msg))) //nolint:gosec // G115: the kernel refuses a message longer than its socket buffer, far below 4 GiB
	Native.PutUint16(msg[4:6], r.Type)
	Native.PutUint16(msg[6:8], r.Flags|FlagRequest)
	Native.PutUint32(msg[8:12], s)
	if err := syscall.Sendto(c.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, fmt.Errorf("netlink: %w", err)
	}
	return s, nil
}

// scratch holds 64 KiB read buffers, shared by every Conn: a read lands in
// one, and only the bytes the kernel sent are kept, so a 20-byte "done" costs
// 20 bytes, not 64 KiB.
var scratch = sync.Pool{New: func() any { b := make([]byte, 1<<16); return &b }}

func (c *Conn) receive() ([]syscall.NetlinkMessage, error) {
	sp := scratch.Get().(*[]byte)
	n, _, err := syscall.Recvfrom(c.fd, *sp, 0)
	if err != nil {
		scratch.Put(sp)
		return nil, fmt.Errorf("netlink: %w", err)
	}
	// A buffer of its own for what was read: the messages kept from one read
	// point into it, and the next read must not overwrite them.
	buf := append([]byte(nil), (*sp)[:n]...)
	scratch.Put(sp)
	msgs, err := syscall.ParseNetlinkMessage(buf)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	return msgs, nil
}

// errno is the error an NLMSG_ERROR message carries, nil for an acknowledgement.
func errno(data []byte) error {
	if len(data) < 4 {
		return errors.New("netlink: a short error message")
	}
	if e := int32(Native.Uint32(data[0:4])); e != 0 { //nolint:gosec // G115: nlmsgerr's error is a C int, read back as one
		return syscall.Errno(-e) //nolint:gosec // G115: the kernel sends the errno negated
	}
	return nil
}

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
func (c *Conn) Execute(r Request) ([]Message, error) {
	s, err := c.send(r)
	if err != nil {
		return nil, err
	}
	var out []Message
	for {
		msgs, err := c.receive()
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Seq != s {
				continue
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return out, nil
			case syscall.NLMSG_ERROR:
				if err := errno(m.Data); err != nil {
					return nil, err
				}
				return out, nil
			default:
				out = append(out, Message{Type: m.Header.Type, Flags: m.Header.Flags, Data: m.Data})
				// An answer that is not part of a dump is complete in one message.
				if m.Header.Flags&FlagMulti == 0 && r.Flags&FlagAck == 0 {
					return out, nil
				}
			}
		}
	}
}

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
func (c *Conn) Pipeline(reqs []Request, window int) ([]error, error) {
	if window < 1 {
		window = 32
	}
	errs := make([]error, len(reqs))
	for start := 0; start < len(reqs); start += window {
		pending := map[uint32]int{}
		for i := start; i < min(start+window, len(reqs)); i++ {
			r := reqs[i]
			r.Flags |= FlagAck
			s, err := c.send(r)
			if err != nil {
				return errs, err
			}
			pending[s] = i
		}
		for len(pending) > 0 {
			msgs, err := c.receive()
			if err != nil {
				return errs, err
			}
			for _, m := range msgs {
				i, ok := pending[m.Header.Seq]
				if !ok || m.Header.Type != syscall.NLMSG_ERROR {
					continue
				}
				errs[i] = errno(m.Data)
				delete(pending, m.Header.Seq)
			}
		}
	}
	return errs, nil
}

// Execute opens a socket of protocol, sends r on it as [Conn.Execute] does,
// and closes it: the simplest way to send one request. It is safe for
// concurrent use, since each call has its own socket. Errors are those of
// [Dial] and [Conn.Execute].
func Execute(protocol int, r Request) ([]Message, error) {
	c, err := Dial(protocol)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	return c.Execute(r)
}

// Generic netlink's controller.
const (
	genlIDCtrl         = 0x10
	ctrlCmdGetFamily   = 3
	ctrlAttrFamilyID   = 1
	ctrlAttrFamilyName = 2
	genlHdrLen         = 4
)

// GenlFamily asks the kernel's generic netlink controller for the family
// called name ("IPVS", "wireguard", "nl80211", ...) and returns its id, with
// version kept as the version of the family's commands that [Genl.Do] will
// send. The lookup needs no privilege. It opens and closes a socket of its
// own, so it is safe for concurrent use.
//
// The family's kernel module must be loaded: if it is not, the error wraps
// syscall.ENOENT (load it with modprobe, or let the first use of the feature
// load it). Errors are prefixed with "generic netlink family <name>: ".
func GenlFamily(name string, version uint8) (Genl, error) {
	b := AppendAttr([]byte{ctrlCmdGetFamily, 1, 0, 0}, ctrlAttrFamilyName, CString(name))
	msgs, err := Execute(Generic, Request{Type: genlIDCtrl, Flags: FlagAck, Body: b})
	if err != nil {
		return Genl{}, fmt.Errorf("generic netlink family %s: %w", name, err)
	}
	for _, m := range msgs {
		if len(m.Data) < genlHdrLen {
			continue
		}
		for _, a := range ParseAttrs(m.Data[genlHdrLen:]) {
			if a.Type == ctrlAttrFamilyID && len(a.Data) >= 2 {
				return Genl{ID: Native.Uint16(a.Data), Version: version}, nil
			}
		}
	}
	return Genl{}, fmt.Errorf("generic netlink family %s: not found", name)
}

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
func (g Genl) Do(cmd uint8, dump bool, attrs []byte) ([][]Attr, error) {
	b := append([]byte{cmd, g.Version, 0, 0}, attrs...)
	flags := uint16(FlagAck)
	if dump {
		flags = FlagDump
	}
	msgs, err := Execute(Generic, Request{Type: g.ID, Flags: flags, Body: b})
	if err != nil {
		return nil, err
	}
	var out [][]Attr
	for _, m := range msgs {
		if len(m.Data) < genlHdrLen {
			continue
		}
		out = append(out, ParseAttrs(m.Data[genlHdrLen:]))
	}
	return out, nil
}
