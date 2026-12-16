package netlink_test

import (
	"errors"
	"fmt"
	"log"
	"syscall"

	"github.com/dmartsapp/go-net/netlink"
)

// Numbers from Linux's headers, written out so the examples build on every
// system (the syscall package names them on Linux only).
const (
	rtmGetLink      = 18 // RTM_GETLINK
	rtmNewLink      = 16 // RTM_NEWLINK
	iflaIfname      = 3  // IFLA_IFNAME
	iflaMTU         = 4  // IFLA_MTU
	sizeofIfInfomsg = 16 // struct ifinfomsg
)

// Every interface, by name and MTU: one dump request on the route protocol,
// its answer read attribute by attribute.
func Example() {
	msgs, err := netlink.Execute(netlink.Route, netlink.Request{
		Type:  rtmGetLink,
		Flags: netlink.FlagDump,
		Body:  make([]byte, sizeofIfInfomsg), // all zero: every interface
	})
	if err != nil {
		log.Fatal(err)
	}
	for _, m := range msgs {
		if m.Type != rtmNewLink || len(m.Data) < sizeofIfInfomsg {
			continue
		}
		index := int32(netlink.Native.Uint32(m.Data[4:8])) //nolint:gosec // G115: ifi_index is a C int, read back as one
		var name string
		var mtu uint32
		for _, a := range netlink.ParseAttrs(m.Data[sizeofIfInfomsg:]) {
			switch a.Type {
			case iflaIfname:
				name = netlink.String(a.Data)
			case iflaMTU:
				mtu = netlink.Uint32(a.Data)
			}
		}
		fmt.Println(index, name, mtu)
	}
}

func ExampleAppendAttr() {
	b := netlink.AppendAttr(nil, iflaIfname, netlink.CString("eth0"))
	b = netlink.AppendAttr(b, iflaMTU, netlink.U32(1500))
	fmt.Println(len(b)) // each padded to four bytes: 4+5 -> 12, 4+4 -> 8
	for _, a := range netlink.ParseAttrs(b) {
		fmt.Printf("%d %v\n", a.Type, a.Data)
	}
	// Output:
	// 20
	// 3 [101 116 104 48 0]
	// 4 [220 5 0 0]
}

func ExampleAppendNested() {
	// IFLA_LINKINFO (18) holding IFLA_INFO_KIND (1) = "dummy", as a request
	// to create a dummy interface carries it.
	info := netlink.AppendAttr(nil, 1, []byte("dummy"))
	b := netlink.AppendNested(nil, 18, info)

	outer := netlink.ParseAttrs(b)[0]
	fmt.Println(outer.Type) // the Nested bit is not part of the type
	inner := netlink.ParseAttrs(outer.Data)[0]
	fmt.Println(inner.Type, string(inner.Data))
	// Output:
	// 18
	// 1 dummy
}

func ExampleCString() {
	v := netlink.CString("wg0")
	fmt.Printf("%v %s\n", v, netlink.String(v))
	// Output: [119 103 48 0] wg0
}

func ExampleString() {
	// A string attribute's value ends in NUL; String stops there.
	fmt.Println(netlink.String([]byte("eth0\x00\x00\x00")))
	fmt.Println(netlink.String([]byte("lo"))) // no NUL: all of it
	// Output:
	// eth0
	// lo
}

func ExampleU16() {
	port := netlink.U16(51820)
	fmt.Println(len(port), netlink.Uint16(port))
	// Output: 2 51820
}

func ExampleU32() {
	b := netlink.AppendAttr(nil, iflaMTU, netlink.U32(9000))
	fmt.Println(netlink.Uint32(netlink.ParseAttrs(b)[0].Data))
	// Output: 9000
}

func ExampleUint16() {
	fmt.Println(netlink.Uint16(netlink.U16(443)))
	fmt.Println(netlink.Uint16([]byte{1})) // too short: 0
	// Output:
	// 443
	// 0
}

func ExampleUint32() {
	fmt.Println(netlink.Uint32(netlink.U32(4242)))
	fmt.Println(netlink.Uint32(nil))
	// Output:
	// 4242
	// 0
}

func ExampleUint64() {
	b := make([]byte, 8)
	netlink.Native.PutUint64(b, 1<<40) // a byte counter, as IPVS sends it
	fmt.Println(netlink.Uint64(b))
	// Output: 1099511627776
}

func ExampleAttr() {
	attrs := []netlink.Attr{{Type: iflaIfname, Data: netlink.CString("veth0")}, {Type: iflaMTU, Data: netlink.U32(1400)}}
	var b []byte
	for _, a := range attrs {
		b = netlink.AppendAttr(b, a.Type, a.Data)
	}
	fmt.Println(len(netlink.ParseAttrs(b)))
	// Output: 2
}

func ExampleParseAttrs() {
	b := netlink.AppendAttr(nil, iflaIfname, netlink.CString("eth0"))
	b = netlink.AppendAttr(b, iflaMTU, netlink.U32(1500))
	for _, a := range netlink.ParseAttrs(b) {
		fmt.Println(a.Type, len(a.Data))
	}
	// Cut short: what is whole is read, nothing past the end.
	fmt.Println(len(netlink.ParseAttrs(b[:14])))
	// Output:
	// 3 5
	// 4 4
	// 1
}

func ExampleDial() {
	c, err := netlink.Dial(netlink.Route)
	if errors.Is(err, errors.ErrUnsupported) {
		log.Fatal("netlink is Linux's")
	}
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	msgs, err := c.Execute(netlink.Request{Type: rtmGetLink, Flags: netlink.FlagDump, Body: make([]byte, sizeofIfInfomsg)})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(msgs), "interfaces")
}

func ExampleConn() {
	// One socket for many requests.
	c, err := netlink.Dial(netlink.Route)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	for _, kind := range []uint16{rtmGetLink, 22 /* RTM_GETADDR */} {
		msgs, err := c.Execute(netlink.Request{Type: kind, Flags: netlink.FlagDump, Body: make([]byte, sizeofIfInfomsg)})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(kind, len(msgs))
	}
}

func ExampleConn_Close() {
	c, err := netlink.Dial(netlink.Generic)
	if err != nil {
		log.Fatal(err)
	}
	if err := c.Close(); err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_Execute() {
	c, err := netlink.Dial(netlink.Route)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// Bring interface 2 down: ifinfomsg with the index, flags 0, change IFF_UP.
	body := make([]byte, sizeofIfInfomsg)
	netlink.Native.PutUint32(body[4:8], 2)
	netlink.Native.PutUint32(body[12:16], 0x1) // IFF_UP
	_, err = c.Execute(netlink.Request{Type: rtmNewLink, Flags: netlink.FlagAck, Body: body})
	if errors.Is(err, syscall.EPERM) {
		log.Fatal("needs root")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleConn_Pipeline() {
	c, err := netlink.Dial(netlink.Route)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	// Set the MTU of interfaces 2 to 9: one request each, sent 32 at a time.
	var reqs []netlink.Request
	for index := 2; index <= 9; index++ {
		body := make([]byte, sizeofIfInfomsg)
		netlink.Native.PutUint32(body[4:8], uint32(index))
		body = netlink.AppendAttr(body, iflaMTU, netlink.U32(1400))
		reqs = append(reqs, netlink.Request{Type: rtmNewLink, Body: body})
	}
	errs, err := c.Pipeline(reqs, 32)
	if err != nil {
		log.Fatal(err) // the socket itself
	}
	for i, e := range errs {
		if e != nil {
			fmt.Println("interface", i+2, e) // ENODEV for an index that is not there
		}
	}
}

func ExampleGenlFamily() {
	g, err := netlink.GenlFamily("wireguard", 1)
	if err != nil {
		log.Fatal(err) // ENOENT: no such family in this kernel
	}
	fmt.Println(g.ID, g.Version)
}

func ExampleGenl() {
	// IPVS's family: its id differs from machine to machine, its name does not.
	g, err := netlink.GenlFamily("IPVS", 1)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("IPVS is family %d, version %d\n", g.ID, g.Version)
}

func ExampleGenl_Do() {
	g, err := netlink.GenlFamily("wireguard", 1)
	if err != nil {
		log.Fatal(err)
	}
	// WG_CMD_GET_DEVICE (0), a dump, for the device named by WGDEVICE_A_IFNAME (2).
	msgs, err := g.Do(0, true, netlink.AppendAttr(nil, 2, netlink.CString("wg0")))
	if err != nil {
		log.Fatal(err)
	}
	for _, attrs := range msgs {
		for _, a := range attrs {
			if a.Type == 6 { // WGDEVICE_A_LISTEN_PORT
				fmt.Println("listening on", netlink.Uint16(a.Data))
			}
		}
	}
}

func ExampleExecute() {
	// One request on a socket of its own, opened and closed for it.
	msgs, err := netlink.Execute(netlink.Route, netlink.Request{Type: rtmGetLink, Flags: netlink.FlagDump, Body: make([]byte, sizeofIfInfomsg)})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(msgs), "interfaces")
}

func ExampleMessage() {
	msgs, err := netlink.Execute(netlink.Route, netlink.Request{Type: rtmGetLink, Flags: netlink.FlagDump, Body: make([]byte, sizeofIfInfomsg)})
	if err != nil {
		log.Fatal(err)
	}
	for _, m := range msgs {
		multi := m.Flags&netlink.FlagMulti != 0 // one part of a dump
		fmt.Println(m.Type, multi, len(m.Data))
	}
}

func ExampleRequest() {
	// Create a dummy interface: what ip link add vip0 type dummy sends.
	body := make([]byte, sizeofIfInfomsg)
	body = netlink.AppendAttr(body, iflaIfname, netlink.CString("vip0"))
	body = netlink.AppendNested(body, 18 /* IFLA_LINKINFO */, netlink.AppendAttr(nil, 1 /* IFLA_INFO_KIND */, []byte("dummy")))
	req := netlink.Request{
		Type:  rtmNewLink,
		Flags: netlink.FlagAck | netlink.FlagCreate | netlink.FlagExcl, // fail if it is there
		Body:  body,
	}
	if _, err := netlink.Execute(netlink.Route, req); err != nil {
		log.Fatal(err) // syscall.EEXIST, syscall.EPERM, ...
	}
}
