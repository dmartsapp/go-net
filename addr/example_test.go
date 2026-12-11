package addr_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os/signal"
	"syscall"
	"time"

	"github.com/dmartsapp/go-net/addr"
)

// A VIP held for as long as this program runs, and no longer: put with a
// 10-second lease and put again every 3 seconds. Killed, the program stops
// renewing and the kernel removes the address by itself.
func Example() {
	vip := netip.MustParsePrefix("192.0.2.10/32")
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		if err := addr.PutAsRoot(vip, 10*time.Second, addr.On("vip0")); err != nil {
			log.Fatal(err)
		}
		select {
		case <-ctx.Done():
			// Gone now rather than when the lease ends.
			if err := addr.DeleteAsRoot(vip.Addr()); err != nil {
				log.Fatal(err)
			}
			return
		case <-t.C:
		}
	}
}

func ExampleList() {
	addrs, err := addr.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, a := range addrs {
		fmt.Println(a.Index, a.Interface, a.Prefix)
	}
}

func ExampleAddr() {
	addrs, err := addr.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, a := range addrs {
		switch {
		case a.Lifetime > 0:
			fmt.Printf("%s on %s: a lease, %s left\n", a.Prefix, a.Interface, a.Lifetime.Round(time.Second))
		case a.HasProto && a.Proto == 116:
			fmt.Printf("%s on %s: added by our program (protocol 116)\n", a.Prefix, a.Interface)
		case a.Label != "":
			fmt.Printf("%s on %s, labelled %s\n", a.Prefix, a.Interface, a.Label)
		}
	}
}

func ExampleAddAsRoot() {
	// The interface is the one on 10.0.0.0/24; kept until removed.
	err := addr.AddAsRoot(netip.MustParsePrefix("10.0.0.50/24"))
	if errors.Is(err, syscall.EEXIST) {
		log.Fatal("this machine has it already")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func ExamplePutAsRoot() {
	// Added, or its lease renewed: the kernel removes it 10 s after the last put.
	if err := addr.PutAsRoot(netip.MustParsePrefix("192.0.2.10/32"), 10*time.Second, addr.On("vip0")); err != nil {
		log.Fatal(err)
	}
}

func ExamplePutAllAsRoot() {
	vips := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("192.0.2.11/32"),
		netip.MustParsePrefix("2001:db8::10/128"),
	}
	// Thousands at a time, on one socket; each address's own result.
	failed, err := addr.PutAllAsRoot(vips, 10*time.Second, addr.On("vip0"))
	if err != nil {
		log.Fatal(err) // the socket itself
	}
	for a, e := range failed {
		fmt.Println(a, e)
	}
}

func ExampleDeleteAsRoot() {
	// Found where it is: the interface needs no naming.
	if err := addr.DeleteAsRoot(netip.MustParseAddr("192.0.2.10")); err != nil {
		log.Fatal(err)
	}
}

func ExampleOption() {
	opts := []addr.Option{addr.On("eth0"), addr.Label("vip")}
	vip := netip.MustParsePrefix("2001:db8::10/128")
	if vip.Addr().Is6() {
		opts = append(opts, addr.NoDAD) // usable at once
	}
	if err := addr.AddAsRoot(vip, opts...); err != nil {
		log.Fatal(err)
	}
}

func ExampleOn() {
	// A VIP on a dummy interface: neither has it nor is on its network, so
	// the interface is named.
	if err := addr.AddAsRoot(netip.MustParsePrefix("192.0.2.10/32"), addr.On("vip0")); err != nil {
		log.Fatal(err)
	}
}

func ExampleLabel() {
	// eth0:vip, as ip addr show and ifconfig list it.
	if err := addr.AddAsRoot(netip.MustParsePrefix("192.0.2.10/32"), addr.On("eth0"), addr.Label("vip")); err != nil {
		log.Fatal(err)
	}
}

func ExampleProto() {
	const ours = 116 // any number 1-255 other programs do not use
	if err := addr.AddAsRoot(netip.MustParsePrefix("192.0.2.10/32"), addr.On("vip0"), addr.Proto(ours)); err != nil {
		log.Fatal(err)
	}
	// Later, perhaps after a restart: find and remove what we added.
	addrs, err := addr.List()
	if err != nil {
		log.Fatal(err)
	}
	for _, a := range addrs {
		if a.HasProto && a.Proto == ours {
			if err := addr.DeleteAsRoot(a.Prefix.Addr(), addr.On(a.Interface)); err != nil {
				log.Fatal(err)
			}
		}
	}
}
