//go:build linux

package netlink

import (
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"time"
)

var seq atomic.Uint32

func init() { seq.Store(uint32(time.Now().UnixNano())) }

// ReceiveTimeout is how long a socket waits for the kernel's answer before
// the request fails.
const ReceiveTimeout = 5 * time.Second

// Conn is a netlink socket of one protocol. A Conn is not safe for use by
// several goroutines at once.
type Conn struct {
	fd int
}

// Dial opens a socket of protocol (Route, Generic, Netfilter or another).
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

// Close closes the socket.
func (c *Conn) Close() error { return syscall.Close(c.fd) }

func (c *Conn) send(r Request) (uint32, error) {
	s := seq.Add(1)
	msg := make([]byte, syscall.NLMSG_HDRLEN, syscall.NLMSG_HDRLEN+len(r.Body))
	msg = append(msg, r.Body...)
	Native.PutUint32(msg[0:4], uint32(len(msg)))
	Native.PutUint16(msg[4:6], r.Type)
	Native.PutUint16(msg[6:8], r.Flags|FlagRequest)
	Native.PutUint32(msg[8:12], s)
	if err := syscall.Sendto(c.fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return 0, fmt.Errorf("netlink: %w", err)
	}
	return s, nil
}

func (c *Conn) receive() ([]syscall.NetlinkMessage, error) {
	// A new buffer for every read: the messages kept from one read point
	// into it, and the next read must not overwrite them.
	buf := make([]byte, 1<<16)
	n, _, err := syscall.Recvfrom(c.fd, buf, 0)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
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
	if e := int32(Native.Uint32(data[0:4])); e != 0 {
		return syscall.Errno(-e)
	}
	return nil
}

// Execute sends one request and returns the messages that answer it: a dump's
// messages, an object asked for, or nothing for an acknowledged change. A
// refusal is its syscall.Errno.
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

// Pipeline sends many requests that each want an acknowledgement (FlagAck is
// added), window of them at a time, and returns each one's error, in order: a
// program changing thousands of objects every few seconds sends them on one
// socket, not one each. The second result is an error of the socket itself,
// after which the rest are not known.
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

// Execute opens a socket of protocol, executes r on it and closes it.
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

// GenlFamily looks a generic netlink family up by name (its kernel module must
// be loaded); version is the version of the family's commands to use.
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

// Do sends cmd with attrs to the family; dump asks for every object. It
// returns each answer's attributes.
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
