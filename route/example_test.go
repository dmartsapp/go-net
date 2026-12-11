package route_test

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"syscall"

	"github.com/dmartsapp/go-net/route"
)

// Which way traffic to an address goes: the route, its interface and gateway.
func Example() {
	table, err := route.Table()
	if err != nil {
		log.Fatal(err)
	}
	dst := netip.MustParseAddr("1.1.1.1")
	r, ok := route.Match(table, dst, "")
	if !ok {
		log.Fatal("no route to ", dst)
	}
	fmt.Println(r.Prefix, "via", r.Gateway, "dev", r.Interface)
}

func ExampleTable() {
	table, err := route.Table()
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range table {
		metric := "-"
		if r.HasMetric {
			metric = fmt.Sprint(r.Metric)
		}
		fmt.Println(r.Prefix, r.Gateway, r.Interface, metric)
	}
}

func ExampleRoute() {
	r := route.Route{Prefix: netip.MustParsePrefix("10.99.0.0/16"), Gateway: netip.MustParseAddr("192.0.2.254"), Interface: "eth0"}
	fmt.Println(r.Prefix, r.Gateway, r.Interface, r.Default())
	// Output: 10.99.0.0/16 192.0.2.254 eth0 false
}

func ExampleRoute_Default() {
	table := []route.Route{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "eth0"},
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Interface: "eth0"},
	}
	for _, r := range table {
		fmt.Println(r.Prefix, r.Default())
	}
	// Output:
	// 0.0.0.0/0 true
	// 192.0.2.0/24 false
}

func ExampleMatch() {
	table := []route.Route{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "eth0"},
		{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Interface: "eth0"},
		{Prefix: netip.MustParsePrefix("10.8.0.0/16"), Interface: "wg0"},
	}
	for _, dst := range []string{"10.8.3.4", "192.0.2.77", "1.1.1.1"} {
		r, _ := route.Match(table, netip.MustParseAddr(dst), "")
		fmt.Println(dst, "->", r.Prefix, r.Interface)
	}
	// Only eth0's routes: 10.8.3.4 goes by its default route there.
	r, _ := route.Match(table, netip.MustParseAddr("10.8.3.4"), "eth0")
	fmt.Println(r.Prefix, r.Gateway)
	// Output:
	// 10.8.3.4 -> 10.8.0.0/16 wg0
	// 192.0.2.77 -> 192.0.2.0/24 eth0
	// 1.1.1.1 -> 0.0.0.0/0 eth0
	// 0.0.0.0/0 192.0.2.1
}

func ExampleGateway() {
	table := []route.Route{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.1"), Interface: "eth0"},
		{Prefix: netip.MustParsePrefix("::/0"), Gateway: netip.MustParseAddr("fe80::1"), Interface: "eth0"},
		{Prefix: netip.MustParsePrefix("10.0.0.0/8"), Gateway: netip.MustParseAddr("10.1.0.1"), Interface: "eth1"},
	}
	gw, ok := route.Gateway(table, "eth0", false)
	fmt.Println(gw, ok)
	gw, ok = route.Gateway(table, "eth0", true)
	fmt.Println(gw, ok)
	gw, ok = route.Gateway(table, "eth1", false) // no default route: the first with a gateway
	fmt.Println(gw, ok)
	// Output:
	// 192.0.2.1 true
	// fe80::1 true
	// 10.1.0.1 true
}

func ExampleVia() {
	// What the system itself would do: no packet is sent.
	ifc, src, err := route.Via(netip.MustParseAddr("1.1.1.1"))
	if err != nil {
		log.Fatal(err) // no route
	}
	fmt.Println("leaves by", ifc, "from", src)
}

func ExampleAddAsRoot() {
	err := route.AddAsRoot(route.Route{
		Prefix:    netip.MustParsePrefix("10.99.0.0/16"),
		Gateway:   netip.MustParseAddr("192.0.2.254"),
		Interface: "eth0", // either may be left out, not both
	})
	if errors.Is(err, syscall.EEXIST) {
		log.Fatal("there is a route to 10.99.0.0/16 already")
	}
	if err != nil {
		log.Fatal(err)
	}
}

// A route that drops what it matches.
func ExampleAddAsRoot_reject() {
	if err := route.AddAsRoot(route.Route{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Reject: true}); err != nil {
		log.Fatal(err)
	}
}

func ExampleReplaceAsRoot() {
	// Added, or put in place of the route to the same prefix and metric.
	err := route.ReplaceAsRoot(route.Route{Prefix: netip.MustParsePrefix("10.99.0.0/16"), Gateway: netip.MustParseAddr("192.0.2.253")})
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleDeleteAsRoot() {
	err := route.DeleteAsRoot(route.Route{Prefix: netip.MustParsePrefix("10.99.0.0/16"), Interface: "eth0"})
	if errors.Is(err, syscall.ESRCH) {
		log.Fatal("no such route")
	}
	if err != nil {
		log.Fatal(err)
	}
}
