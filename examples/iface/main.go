// Command iface shows the iface module: listing and finding interfaces as any
// user, and - on Linux, as root - creating, changing and removing them.
//
//	go run ./iface list
//	go run ./iface find en0
//	go run ./iface source en0 2001:db8::1
//	sudo go run ./iface add-dummy vip0 noarp
//	sudo go run ./iface add-veth veth0 veth1
//	sudo go run ./iface add-ipip tun0 198.51.100.1 198.51.100.2 64
//	sudo go run ./iface add-ipip-external tunl1
//	sudo go run ./iface mtu veth0 1400
//	sudo go run ./iface mac veth0 52:54:00:12:34:56
//	sudo go run ./iface down veth0
//	sudo go run ./iface up veth0
//	sudo go run ./iface delete vip0
//
// Plumbing an address with a timeout - a lease the kernel ends by itself unless
// it is renewed (go-net/addr's PutAsRoot):
//
//	sudo go run ./iface plumb vip0 192.0.2.10/32 10s        # renewed until Ctrl+C, then lapses
//	sudo go run ./iface plumb vip0 192.0.2.10/32 10s 1m     # renewed for a minute, then lapses
package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"time"

	"github.com/dmartsapp/go-net/addr"
	"github.com/dmartsapp/go-net/iface"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "list":
		var links []iface.Link
		if links, err = iface.List(); err == nil {
			for _, l := range links {
				fmt.Printf("%d\t%s\t%s\t%s\tmtu %d\t%s\n", l.Index, l.Name, kind(l.Kind), l.Flags, l.MTU, l.HardwareAddr)
			}
		}
	case "find":
		need(args, 1)
		var i *iface.Interface
		if i, err = iface.Find(args[0]); err == nil {
			fmt.Printf("%s: %v\n", i.Name, i.Addrs)
		}
	case "source":
		need(args, 2)
		var i *iface.Interface
		if i, err = iface.Find(args[0]); err == nil {
			var src netip.Addr
			if src, err = i.SourceFor(netip.MustParseAddr(args[1])); err == nil {
				fmt.Println(src)
			}
		}
	case "add-dummy":
		need(args, 1)
		var opts []iface.Option
		if len(args) > 1 && args[1] == "noarp" {
			opts = append(opts, iface.NoARP)
		}
		err = iface.AddDummyAsRoot(args[0], opts...)
	case "add-veth":
		need(args, 2)
		err = iface.AddVethAsRoot(args[0], args[1])
	case "add-ipip":
		need(args, 3)
		t := iface.IPIP{Local: netip.MustParseAddr(args[1]), Remote: netip.MustParseAddr(args[2])}
		if len(args) > 3 {
			ttl, _ := strconv.Atoi(args[3])
			t.TTL = uint8(ttl)
		}
		err = iface.AddIPIPAsRoot(args[0], t)
	case "add-ipip-external":
		need(args, 1)
		err = iface.AddIPIPExternalAsRoot(args[0])
	case "up", "down":
		need(args, 1)
		err = withIndex(args[0], func(i int) error { return iface.SetUpAsRoot(i, os.Args[1] == "up") })
	case "mtu":
		need(args, 2)
		mtu, _ := strconv.Atoi(args[1])
		err = withIndex(args[0], func(i int) error { return iface.SetMTUAsRoot(i, mtu) })
	case "mac":
		need(args, 2)
		mac, perr := net.ParseMAC(args[1])
		if perr != nil {
			die(perr)
		}
		err = withIndex(args[0], func(i int) error { return iface.SetHardwareAddrAsRoot(i, mac) })
	case "delete":
		need(args, 1)
		err = withIndex(args[0], iface.DeleteAsRoot)
	case "plumb":
		need(args, 3)
		lifetime, perr := time.ParseDuration(args[2])
		if perr != nil {
			die(perr)
		}
		var hold time.Duration // 0: until Ctrl+C
		if len(args) > 3 {
			if hold, perr = time.ParseDuration(args[3]); perr != nil {
				die(perr)
			}
		}
		err = withIndex(args[0], func(i int) error { return plumb(i, netip.MustParsePrefix(args[1]), lifetime, hold) })
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
}

// plumb holds p on the interface as a lease of lifetime, renewing it every
// third of that, for hold (or until Ctrl+C); then it stops renewing and
// watches the kernel take the address away by itself.
func plumb(index int, p netip.Prefix, lifetime, hold time.Duration) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if hold > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, hold)
		defer cancel()
	}
	o := addr.Options{Flags: addr.NoDAD}
	for {
		if err := addr.PutAsRoot(index, p, o, lifetime); err != nil {
			return err
		}
		fmt.Printf("%s  %s held: it lapses %s from now unless renewed\n", time.Now().Format("15:04:05"), p, lifetime)
		select {
		case <-ctx.Done():
			fmt.Printf("%s  stopped renewing; the kernel removes %s by itself\n", time.Now().Format("15:04:05"), p)
			return watchLapse(index, p, lifetime)
		case <-time.After(lifetime / 3):
		}
	}
}

// watchLapse waits for the address to go, and says when it went.
func watchLapse(index int, p netip.Prefix, lifetime time.Duration) error {
	start := time.Now()
	for time.Since(start) < lifetime+5*time.Second {
		list, err := addr.List()
		if err != nil {
			return err
		}
		there := false
		for _, a := range list {
			if a.Index == index && a.Prefix.Addr() == p.Addr() {
				there = true
			}
		}
		if !there {
			fmt.Printf("%s  %s lapsed, %s after the last renewal stopped\n", time.Now().Format("15:04:05"), p, time.Since(start).Round(100*time.Millisecond))
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("%s is still there %s after its lifetime", p, 5*time.Second)
}

func withIndex(name string, f func(int) error) error {
	l, err := iface.ByName(name)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return f(l.Index)
}

func kind(k string) string {
	if k == "" {
		return "-"
	}
	return k
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: iface list | find NAME | source NAME DST | add-dummy NAME [noarp] | add-veth A B |\n"+
		"       add-ipip NAME LOCAL REMOTE [TTL] | add-ipip-external NAME | up|down NAME | mtu NAME N | mac NAME MAC | delete NAME |\n"+
		"       plumb NAME PREFIX LIFETIME [HOLD]")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
