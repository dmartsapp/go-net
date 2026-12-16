// Package netlink speaks Linux's netlink: requests and their answers on a
// socket of one protocol, attributes built and read, and generic netlink
// families looked up and asked. go-net's addr, iface, route, neigh and ipvs
// modules are built on it; it is public for programs that speak another
// netlink family of their own (nftables, for one).
//
// # The usual shape
//
// A request is a message type (RTM_GETLINK, RTM_NEWADDR, a generic family's
// id, ...), flags and a body: the family's fixed header (an ifinfomsg, an
// ifaddrmsg, a genlmsghdr) followed by attributes built with [AppendAttr] and
// [AppendNested]. [Execute] sends one request on a socket of its own and
// returns the answer's messages; [Dial] keeps a socket for many requests, and
// [Conn.Pipeline] sends thousands of changes on it without waiting for each.
// Each [Message] holds the data after the netlink header: the same fixed
// header, then attributes read with [ParseAttrs].
//
//   - A dump (every link, every address) needs [FlagDump] and is answered
//     with one message per object.
//   - A change (RTM_NEW*, RTM_DEL*, RTM_SET*) needs [FlagAck]: the kernel says
//     nothing when a change works unless it was asked to, so without FlagAck
//     Execute waits [ReceiveTimeout] (5 seconds) and fails with
//     syscall.EAGAIN even though the change was made.
//   - A get of one object needs no flag and is answered with one message.
//
// # Systems
//
// The attribute functions work everywhere, so code that builds or reads
// messages can be tested on any system. Sockets exist only on Linux: elsewhere
// [Dial], [Execute], [Conn.Execute], [Conn.Pipeline], [GenlFamily] and
// [Genl.Do] return an error that wraps errors.ErrUnsupported.
//
// # Privileges
//
// The socket needs nothing. Each request needs what the kernel asks of it: a
// dump or a get works as any user, a change needs CAP_NET_ADMIN (and fails
// with syscall.EPERM without it). The functions here carry requests and do not
// know which they are, so none of them ends in AsRoot.
//
// # Errors
//
// A request the kernel refuses returns its errno as a bare syscall.Errno, so
// errors.Is(err, syscall.EEXIST) and err == syscall.EEXIST both work. Errors of
// the socket itself (open, send, receive, a timeout) wrap the syscall error
// with a "netlink: " prefix; errors.Is still finds the errno.
//
// # Concurrency
//
// The package functions ([Execute], [GenlFamily], [Genl.Do]) open a socket per
// call and are safe to call from many goroutines. A [Conn] is not: give each
// goroutine its own. Sequence numbers come from one process-wide counter, so
// answers are never matched to the wrong request.
package netlink

import (
	"encoding/binary"
	"fmt"
)

// Protocols, the third argument of socket(AF_NETLINK, SOCK_RAW, protocol),
// for [Dial] and [Execute]. Any other NETLINK_* number from linux/netlink.h
// (NETLINK_XFRM = 6, NETLINK_AUDIT = 9, ...) works too; a number the kernel
// does not know fails with syscall.EPROTONOSUPPORT.
const (
	Route     = 0  // NETLINK_ROUTE: links, addresses, routes, neighbours, rules, qdiscs
	Netfilter = 12 // NETLINK_NETFILTER: nftables, conntrack and the rest of netfilter
	Generic   = 16 // NETLINK_GENERIC: families looked up by name with GenlFamily (IPVS, WireGuard, nl80211, ...)
)

// Message flags (NLM_F_* in linux/netlink.h), for [Request.Flags] and as
// found in [Message.Flags].
//
// Some values mean one thing on a get request (RTM_GET*) and another on a
// new request (RTM_NEW*): FlagRoot and FlagReplace are both 0x100, FlagMatch
// and FlagExcl both 0x200. Use the name that matches the request, so the code
// says what it means.
const (
	// FlagRequest (0x1) marks a message as a request. Execute and Pipeline
	// always add it; there is no need to set it.
	FlagRequest = 0x1

	// FlagMulti (0x2) is set by the kernel on each message of a multi-part
	// answer, such as a dump's; the answer ends with an NLMSG_DONE that
	// Execute consumes. Look for it in Message.Flags; it is not for requests.
	FlagMulti = 0x2

	// FlagAck (0x4) asks the kernel to confirm a request, success or not.
	// Every change needs it with Execute (see the package documentation);
	// Pipeline and Genl.Do add it themselves.
	FlagAck = 0x4

	// FlagRoot (0x100, get requests) asks for the whole table, not one entry.
	FlagRoot = 0x100

	// FlagMatch (0x200, get requests) asks for every entry that matches the
	// request. Few families act on it alone; use FlagDump.
	FlagMatch = 0x200

	// FlagDump (0x300 = FlagRoot | FlagMatch, get requests) asks for every
	// object: one message for each, with FlagMulti set.
	FlagDump = FlagRoot | FlagMatch

	// FlagReplace (0x100, new requests) replaces an object that exists
	// instead of failing with syscall.EEXIST.
	FlagReplace = 0x100

	// FlagExcl (0x200, new requests) fails with syscall.EEXIST if the object
	// exists.
	FlagExcl = 0x200

	// FlagCreate (0x400, new requests) creates the object if it does not
	// exist. Without it some families refuse (syscall.ENOENT or
	// syscall.ENODEV) and some create it anyway with a warning in the kernel
	// log, so set it whenever a new object is meant. FlagCreate|FlagExcl is
	// "create, never touch an existing one"; FlagCreate|FlagReplace is
	// "create or replace".
	FlagCreate = 0x400

	// FlagAppend (0x800, new requests) adds the object at the end of its list,
	// beside existing ones with the same key (a second route to one prefix,
	// for one), instead of replacing or refusing.
	FlagAppend = 0x800
)

// Nested (0x8000, NLA_F_NESTED) is the bit [AppendNested] sets in an
// attribute's type to mark that its value is more attributes. [ParseAttrs]
// clears it, so a nested attribute's [Attr.Type] compares equal to its plain
// type number; read its value with ParseAttrs again.
const Nested = 1 << 15

// Native is the byte order of netlink headers and of most numeric attributes:
// the machine's own (little-endian on amd64 and arm64). Use it for the fixed
// headers (ifinfomsg, ifaddrmsg, ...) at the start of a body. A few values are
// kept in network order (big-endian) instead, such as ports and some
// addresses in netfilter and IPVS; use binary.BigEndian for those, as the
// family's documentation says.
var Native = binary.NativeEndian

// Attr is one attribute as [ParseAttrs] reads it.
type Attr struct {
	// Type is the attribute's type number (IFLA_IFNAME, IFA_ADDRESS, ...)
	// with the Nested bit cleared. NLA_F_NET_BYTEORDER (0x4000) is not
	// cleared; families that set it say so.
	Type uint16

	// Data is the value, without the four-byte header or the padding. It
	// points into the slice given to ParseAttrs and is not a copy: it stays
	// valid as long as that slice does, and changing one changes the other.
	Data []byte
}

// maxAttrData is the most data an attribute can hold: its length, a 16-bit
// count, includes the four-byte header.
const maxAttrData = 0xffff - 4

// AppendAttr appends one attribute to b and returns the extended slice, as
// append does: a four-byte header (length, then typ, both in [Native] order),
// data, then zero bytes up to the next multiple of four. The length counts
// the header and data, not the padding, as the kernel expects.
//
// data may be empty (a flag attribute) and is copied. Its length must be at
// most 65531 bytes, the most a 16-bit length can describe with the header:
// AppendAttr panics on a longer one, since its length would wrap and the rest
// of data would be read as attributes of their own. Check the length of data
// that comes from outside before.
func AppendAttr(b []byte, typ uint16, data []byte) []byte {
	if len(data) > maxAttrData {
		panic(fmt.Sprintf("netlink: a %d-byte attribute is longer than the %d bytes a netlink attribute can hold", len(data), maxAttrData))
	}
	var h [4]byte
	Native.PutUint16(h[0:2], uint16(4+len(data))) //nolint:gosec // G115: at most 4+65531, checked above
	Native.PutUint16(h[2:4], typ)
	b = append(b, h[:]...)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// AppendNested appends an attribute whose value is attrs (attributes built
// with [AppendAttr] or AppendNested), with the [Nested] bit set in its type,
// and returns the extended slice. The same 65531-byte limit applies to attrs.
func AppendNested(b []byte, typ uint16, attrs []byte) []byte {
	return AppendAttr(b, typ|Nested, attrs)
}

// ParseAttrs reads the attributes in b, in order, skipping each one's padding.
// It does not copy: each [Attr.Data] points into b.
//
// It never reads past b and never panics. It stops at the first attribute
// whose length is under four bytes or runs past the end, and returns those
// before it, so a truncated or hostile message gives fewer attributes, not an
// error. It returns nil for an empty or too short b. It does not look inside
// nested attributes; call it again on their Data.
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

// String is a string attribute's value: b up to its first NUL byte, or all of
// b if it has none (a few attributes are not NUL-terminated).
func String(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// CString is s as a NUL-terminated string attribute's value: a new slice
// holding s and one zero byte, which most families (IFLA_IFNAME, generic
// family names, ...) require. s should not itself hold a NUL.
func CString(s string) []byte { return append([]byte(s), 0) }

// U16 is v as a 2-byte attribute value in [Native] order: a new slice.
func U16(v uint16) []byte { b := make([]byte, 2); Native.PutUint16(b, v); return b }

// U32 is v as a 4-byte attribute value in [Native] order: a new slice.
func U32(v uint32) []byte { b := make([]byte, 4); Native.PutUint32(b, v); return b }

// Uint16 reads a 2-byte attribute value in [Native] order. It returns 0 if b
// holds fewer than 2 bytes and ignores any bytes after the first 2.
func Uint16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return Native.Uint16(b)
}

// Uint32 reads a 4-byte attribute value in [Native] order. It returns 0 if b
// holds fewer than 4 bytes and ignores any bytes after the first 4.
func Uint32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return Native.Uint32(b)
}

// Uint64 reads an 8-byte attribute value in [Native] order (counters, for
// one). It returns 0 if b holds fewer than 8 bytes and ignores any bytes
// after the first 8.
func Uint64(b []byte) uint64 {
	if len(b) < 8 {
		return 0
	}
	return Native.Uint64(b)
}

// Message is one message of an answer, as [Execute] and [Conn.Execute]
// return it.
type Message struct {
	// Type is the message type: for route, the object's RTM_NEW* type (a
	// dump of links answers with RTM_NEWLINK messages); for generic netlink,
	// the family's id. NLMSG_DONE and NLMSG_ERROR never appear here: Execute
	// consumes them.
	Type uint16

	// Flags are the message's NLM_F_* flags; FlagMulti is set on each part of
	// a dump.
	Flags uint16

	// Data is everything after the 16-byte netlink header: the family's
	// fixed header, then attributes. It belongs to the caller and stays valid
	// after later requests.
	Data []byte
}

// Request is one request for [Execute], [Conn.Execute] or [Conn.Pipeline].
type Request struct {
	// Type is the message type: RTM_GETLINK, RTM_NEWADDR and so on for
	// [Route], or a generic family's [Genl.ID].
	Type uint16

	// Flags are NLM_F_* flags: FlagDump for a dump, FlagAck for a change,
	// and FlagCreate, FlagExcl, FlagReplace or FlagAppend as the change needs.
	// FlagRequest is always added.
	Flags uint16

	// Body is the data after the netlink header, which the package writes:
	// the family's fixed header (zeroed is fine for most dumps; it must be
	// there even then), then attributes.
	Body []byte
}

// Genl is a generic netlink family, as [GenlFamily] returns it.
type Genl struct {
	// ID is the family's message type, which the kernel gives the family
	// when its module loads; it differs between machines and boots, so look
	// it up with GenlFamily rather than keep it.
	ID uint16

	// Version is the version of the family's commands that [Genl.Do] puts in
	// each request's generic header. It comes from the caller, not the
	// kernel: the family's own documentation says which to use (IPVS: 1).
	Version uint8
}
