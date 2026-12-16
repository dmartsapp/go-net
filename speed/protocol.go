package speed

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// The wire format (PROTOCOL.md says it in words). Every TCP connection to a
// server starts with a preamble: the magic, then 'C' and the protocol
// version for the control connection, or 'D', the test's token, the
// direction and the stream for a data connection. The control connection
// then carries JSON messages, one per line.
const (
	magic       = "GNSPEED"
	kindControl = 'C'
	kindData    = 'D'
	tokenLen    = 16

	// maxLine is the longest control message: a long test's result, every
	// interval of every stream, fits with room to spare.
	maxLine = 16 << 20

	// udpHeaderLen is a UDP datagram's header: the token's first 8 bytes,
	// the sequence number, the send time (nanoseconds since the sender
	// started) and the stream; then the direction byte.
	udpHeaderLen = 8 + 8 + 8 + 2 + 1
)

type token [tokenLen]byte

func newToken() (t token) {
	_, _ = rand.Read(t[:])
	return t
}

func (t token) String() string { return hex.EncodeToString(t[:]) }

func parseToken(s string) (t token, err error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != tokenLen {
		return t, fmt.Errorf("a token must be %d hex digits, not %q", tokenLen*2, s)
	}
	copy(t[:], b)
	return t, nil
}

func controlPreamble() []byte {
	return append([]byte(magic), kindControl, Version)
}

func dataPreamble(t token, d Direction, stream int) []byte {
	b := append([]byte(magic), kindData)
	b = append(b, t[:]...)
	b = append(b, byte(d))                                  //nolint:gosec // G115: a Direction, 0 to 2
	return binary.BigEndian.AppendUint16(b, uint16(stream)) //nolint:gosec // G115: a stream, 1 to MaxStreams
}

// accept is the server's yes: the test's token, and the UDP port to send to
// (the server's own port) for a UDP test.
type accept struct {
	Token   string `json:"token"`
	UDPPort int    `json:"udp_port,omitempty"`
}

// sent is what a sender sent in one direction, stream by stream.
type sent struct {
	Direction Direction `json:"direction"`
	Bytes     []int64   `json:"bytes"`
	Packets   []int64   `json:"packets,omitempty"`
}

// message is one control message; exactly one field is set.
type message struct {
	Hello    *settings `json:"hello,omitempty"`
	Accept   *accept   `json:"accept,omitempty"`
	Refuse   string    `json:"refuse,omitempty"`
	Ready    bool      `json:"ready,omitempty"`
	Interval *Interval `json:"interval,omitempty"`
	Sent     *sent     `json:"sent,omitempty"`
	Result   *Flow     `json:"result,omitempty"`
	Abort    string    `json:"abort,omitempty"`
}

// control is a test's control connection: messages one per line, written
// from any goroutine.
type control struct {
	conn net.Conn
	r    *bufio.Reader
	wmu  sync.Mutex
}

func newControl(conn net.Conn, r *bufio.Reader) *control {
	if r == nil {
		r = bufio.NewReader(conn)
	}
	return &control{conn: conn, r: r}
}

func (c *control) send(m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.conn.Write(append(b, '\n'))
	return err
}

// errLineTooLong is a control message longer than maxLine.
var errLineTooLong = errors.New("a control message was too long")

func (c *control) recv() (message, error) {
	var line []byte
	for {
		part, err := c.r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxLine {
			return message{}, errLineTooLong
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return message{}, err
		}
	}
	var m message
	if err := json.Unmarshal(bytes.TrimSpace(line), &m); err != nil {
		return message{}, fmt.Errorf("a control message that is not one: %w", err)
	}
	return m, nil
}

// recvWithin waits at most d for a message.
func (c *control) recvWithin(d time.Duration) (message, error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(d))
	defer func() { _ = c.conn.SetReadDeadline(time.Time{}) }()
	return c.recv()
}
