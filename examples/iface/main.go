// Command iface shows the iface module: listing and finding interfaces as any
// user, and - on Linux, as root - creating, changing and removing them.
//
//	go run ./iface list
//	go run ./iface find en0
//	go run ./iface source en0 2001:db8::1
//
// Creating takes a name, and options only where the defaults do not do:
//
//	sudo go run ./iface add-dummy vip0                       # up, the next free index
//	sudo go run ./iface add-dummy vip0 noarp index=4242
//	sudo go run ./iface add-veth veth0                       # and its peer veth0p
//	sudo go run ./iface add-veth veth0 peer=veth1 index=500 peer-index=501
//	sudo go run ./iface add-ipip tun0 198.51.100.2           # the far end only
//	sudo go run ./iface add-ipip tun0 198.51.100.2 local=198.51.100.1 ttl=64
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
//	sudo go run ./iface plumb 192.0.2.10/32 10s on=vip0      # renewed until Ctrl+C, then lapses
//	sudo go run ./iface plumb 192.0.2.10/32 10s 1m on=vip0   # renewed for a minute, then lapses
//	sudo go run ./iface plumb 10.0.0.50/24 10s               # on the interface on 10.0.0.0/24
package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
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
				for _, a := range l.Addrs {
					fmt.Printf("\t%s\n", a.Prefix)
				}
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
		err = show(iface.AddDummyAsRoot(args[0], options(args[1:])...))
	case "add-veth":
		need(args, 1)
		err = show(iface.AddVethAsRoot(args[0], options(args[1:])...))
	case "add-ipip":
		need(args, 2)
		err = show(iface.AddIPIPAsRoot(args[0], netip.MustParseAddr(args[1]), options(args[2:])...))
	case "add-ipip-external":
		need(args, 1)
		err = show(iface.AddIPIPExternalAsRoot(args[0], options(args[1:])...))
	case "up", "down":
		need(args, 1)
		err = iface.SetUpAsRoot(args[0], os.Args[1] == "up")
	case "mtu":
		need(args, 2)
		mtu, _ := strconv.Atoi(args[1])
		err = iface.SetMTUAsRoot(args[0], mtu)
	case "mac":
		need(args, 2)
		mac, perr := net.ParseMAC(args[1])
		if perr != nil {
			die(perr)
		}
		err = iface.SetHardwareAddrAsRoot(args[0], mac)
	case "delete":
		need(args, 1)
		err = iface.DeleteAsRoot(args[0])
	case "plumb":
		need(args, 2)
		lifetime, perr := time.ParseDuration(args[1])
		if perr != nil {
			die(perr)
		}
		var hold time.Duration // 0: until Ctrl+C
		var on []addr.Option
		for _, a := range args[2:] {
			if name, ok := strings.CutPrefix(a, "on="); ok {
				on = append(on, addr.On(name))
			} else if hold, perr = time.ParseDuration(a); perr != nil {
				die(perr)
			}
		}
		err = plumb(netip.MustParsePrefix(args[0]), lifetime, hold, on)
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
}

// options turns words into creation options: noarp, down, index=N, peer=NAME,
// peer-index=N, local=ADDR, ttl=N.
func options(words []string) []iface.Option {
	var opts []iface.Option
	for _, w := range words {
		k, v, _ := strings.Cut(w, "=")
		n, _ := strconv.Atoi(v)
		switch k {
		case "noarp":
			opts = append(opts, iface.NoARP)
		case "down":
			opts = append(opts, iface.Down)
		case "index":
			opts = append(opts, iface.Index(n))
		case "peer":
			opts = append(opts, iface.Peer(v))
		case "peer-index":
			opts = append(opts, iface.PeerIndex(n))
		case "local":
			opts = append(opts, iface.LocalEnd(netip.MustParseAddr(v)))
		case "ttl":
			ttl, err := strconv.ParseUint(v, 10, 8)
			if err != nil {
				die(err)
			}
			opts = append(opts, iface.TTL(uint8(ttl)))
		default:
			die(fmt.Errorf("%q: not an option (noarp, down, index=N, peer=NAME, peer-index=N, local=ADDR, ttl=N)", w))
		}
	}
	return opts
}

// show prints the interface just created.
func show(l iface.Link, err error) error {
	if err == nil {
		fmt.Printf("created %s: index %d, %s, %s\n", l.Name, l.Index, kind(l.Kind), l.Flags)
	}
	return err
}

// plumb holds p as a lease of lifetime, renewing it every third of that, for
// hold (or until Ctrl+C); then it stops renewing and watches the kernel take
// the address away by itself.
func plumb(p netip.Prefix, lifetime, hold time.Duration, on []addr.Option) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if hold > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, hold)
		defer cancel()
	}
	opts := append([]addr.Option{addr.NoDAD}, on...)
	for {
		if err := addr.PutAsRoot(p, lifetime, opts...); err != nil {
			return err
		}
		fmt.Printf("%s  %s held: it lapses %s from now unless renewed\n", time.Now().Format("15:04:05"), p, lifetime)
		select {
		case <-ctx.Done():
			fmt.Printf("%s  stopped renewing; the kernel removes %s by itself\n", time.Now().Format("15:04:05"), p)
			return watchLapse(p, lifetime)
		case <-time.After(lifetime / 3):
		}
	}
}

// watchLapse waits for the address to go, and says when it went.
func watchLapse(p netip.Prefix, lifetime time.Duration) error {
	start := time.Now()
	for time.Since(start) < lifetime+5*time.Second {
		list, err := addr.List()
		if err != nil {
			return err
		}
		there := false
		for _, a := range list {
			if a.Prefix.Addr() == p.Addr() {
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
	fmt.Fprintln(os.Stderr, "usage: iface list | find NAME | source NAME DST |\n"+
		"       add-dummy NAME [OPTION...] | add-veth NAME [OPTION...] | add-ipip NAME REMOTE [OPTION...] | add-ipip-external NAME |\n"+
		"       up|down NAME | mtu NAME N | mac NAME MAC | delete NAME | plumb PREFIX LIFETIME [HOLD] [on=NAME]\n"+
		"options: noarp down index=N peer=NAME peer-index=N local=ADDR ttl=N")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
