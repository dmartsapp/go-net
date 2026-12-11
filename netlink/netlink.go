// Package netlink speaks Linux's netlink: requests and their answers on a
// socket of one protocol, attributes built and read, and generic netlink
// families looked up and asked. go-net's addr, link, neigh and ipvs modules are
// built on it; it is public for programs that speak another netlink family of
// their own (nftables, for one).
//
// The attribute functions work everywhere, so code that builds or reads
// messages can be tested on any system; sockets exist only on Linux, and
// elsewhere Dial and Execute return an error that wraps errors.ErrUnsupported.
//
// A request the kernel refuses returns its errno as a syscall.Errno, so
// errors.Is(err, syscall.EEXIST) and the like work.
package netlink

import "encoding/binary"

// Protocols, the third argument of socket(AF_NETLINK, ...).
const (
	Route     = 0  // NETLINK_ROUTE: links, addresses, routes, neighbours
	Netfilter = 12 // NETLINK_NETFILTER: nftables and the rest of netfilter
	Generic   = 16 // NETLINK_GENERIC: families looked up by name (IPVS, ...)
)

// Message flags (NLM_F_*).
const (
	FlagRequest = 0x1
	FlagMulti   = 0x2
	FlagAck     = 0x4
	FlagRoot    = 0x100
	FlagMatch   = 0x200
	FlagDump    = FlagRoot | FlagMatch
	FlagReplace = 0x100
	FlagExcl    = 0x200
	FlagCreate  = 0x400
	FlagAppend  = 0x800
)

// Nested marks an attribute that holds attributes (NLA_F_NESTED).
const Nested = 1 << 15

// Native is the byte order of netlink headers and of most attributes: the
// machine's own.
var Native = binary.NativeEndian

// Attr is one attribute: a type, without the Nested bit, and its value.
type Attr struct {
	Type uint16
	Data []byte
}

// AppendAttr appends an attribute to b, padded to four bytes.
func AppendAttr(b []byte, typ uint16, data []byte) []byte {
	var h [4]byte
	Native.PutUint16(h[0:2], uint16(4+len(data)))
	Native.PutUint16(h[2:4], typ)
	b = append(b, h[:]...)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// AppendNested appends an attribute holding attrs, with the Nested bit set.
func AppendNested(b []byte, typ uint16, attrs []byte) []byte {
	return AppendAttr(b, typ|Nested, attrs)
}

// ParseAttrs reads the attributes in b. It stops at the first one that runs
// past the end, so a truncated or hostile message cannot make it read past b.
func ParseAttrs(b []byte) []Attr {
	var out []Attr
	for len(b) >= 4 {
		l := int(Native.Uint16(b[0:2]))
		if l < 4 || l > len(b) {
			break
		}
		out = append(out, Attr{Type: Native.Uint16(b[2:4]) &^ Nested, Data: b[4:l]})
		l = (l + 3) &^ 3
		if l > len(b) {
			break
		}
		b = b[l:]
	}
	return out
}

// String is a NUL-terminated string attribute's value.
func String(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// CString is s as a NUL-terminated string attribute's value.
func CString(s string) []byte { return append([]byte(s), 0) }

// U16 is v in the machine's byte order, as most attributes hold numbers.
func U16(v uint16) []byte { b := make([]byte, 2); Native.PutUint16(b, v); return b }

// U32 is v in the machine's byte order.
func U32(v uint32) []byte { b := make([]byte, 4); Native.PutUint32(b, v); return b }

// Uint16 decodes a native-endian u16 attribute value; 0 if b is too short.
func Uint16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return Native.Uint16(b)
}

// Uint32 decodes a native-endian u32 attribute value; 0 if b is too short.
func Uint32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return Native.Uint32(b)
}

// Uint64 decodes a native-endian u64 attribute value; 0 if b is too short.
func Uint64(b []byte) uint64 {
	if len(b) < 8 {
		return 0
	}
	return Native.Uint64(b)
}

// Message is one message of an answer: its type, flags and the data after the
// header.
type Message struct {
	Type  uint16
	Flags uint16
	Data  []byte
}

// Request is one request: a message type, flags (FlagRequest is added) and a
// body.
type Request struct {
	Type  uint16
	Flags uint16
	Body  []byte
}

// Genl is a generic netlink family: its id, looked up by name, and the
// version of its commands.
type Genl struct {
	ID      uint16
	Version uint8
}
