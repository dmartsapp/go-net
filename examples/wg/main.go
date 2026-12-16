// Command wg shows the wg module: a WireGuard tunnel between two machines on
// different networks. Linux, as root, but for the keys.
//
// Keys, as wg(8) writes them - each machine makes its own and gives the other
// its public key:
//
//	go run ./wg key > a.key                  # a private key; keep it to this machine
//	go run ./wg pub a.key                    # its public key: give it to the peer
//	go run ./wg psk > ab.psk                 # optional: a key both share
//
// Machine A (public address 198.51.100.1), reached by B:
//
//	sudo go run ./wg up wg0 a.key listen=51820 address=10.9.0.1/24
//	sudo go run ./wg peer wg0 B_PUBLIC_KEY allow=10.9.0.2/32
//
// Machine B, behind NAT, with a network 192.168.20.0/24 for A to reach:
//
//	sudo go run ./wg up wg0 b.key address=10.9.0.2/24
//	sudo go run ./wg peer wg0 A_PUBLIC_KEY endpoint=198.51.100.1:51820 allow=10.9.0.1/32
//
// and on A, to reach B's network through the tunnel (B forwards it):
//
//	sudo go run ./wg peer wg0 B_PUBLIC_KEY allow=10.9.0.2/32,192.168.20.0/24
//
// Then, on either:
//
//	sudo go run ./wg show wg0
//	sudo go run ./wg peer wg0 KEY keepalive=0 psk=ab.psk noroutes
//	sudo go run ./wg remove wg0 KEY
//	sudo go run ./wg down wg0
package main

import (
	"cmp"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dmartsapp/go-net/wg"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "key", "psk":
		var k wg.Key
		if os.Args[1] == "key" {
			k, err = wg.NewKey()
		} else {
			k, err = wg.NewPresharedKey()
		}
		if err == nil {
			fmt.Println(k)
		}
	case "pub":
		need(args, 1)
		var k wg.Key
		if k, err = readKey(args[0]); err == nil {
			fmt.Println(k.Public())
		}
	case "up":
		need(args, 2)
		var k wg.Key
		if k, err = readKey(args[1]); err == nil {
			err = wg.AddAsRoot(args[0], k, deviceOptions(args[2:])...)
		}
	case "peer":
		need(args, 2)
		var k wg.Key
		var opts []wg.PeerOption
		if k, err = wg.ParseKey(args[1]); err == nil {
			if opts, err = peerOptions(args[2:]); err == nil {
				err = wg.SetPeerAsRoot(args[0], k, opts...)
			}
		}
	case "remove":
		need(args, 2)
		var k wg.Key
		if k, err = wg.ParseKey(args[1]); err == nil {
			err = wg.RemovePeerAsRoot(args[0], k)
		}
	case "show":
		need(args, 1)
		var d wg.Device
		if d, err = wg.ShowAsRoot(args[0]); err == nil {
			show(d)
		}
	case "down":
		need(args, 1)
		err = wg.DeleteAsRoot(args[0])
	default:
		usage()
	}
	if err != nil {
		die(err)
	}
}

// readKey reads a key from a file, as wg genkey writes it; "-" is stdin.
func readKey(path string) (wg.Key, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(path) //nolint:gosec // G304: the file named on the command line
	}
	if err != nil {
		return wg.Key{}, err
	}
	return wg.ParseKey(strings.TrimSpace(string(b)))
}

func deviceOptions(args []string) []wg.Option {
	var opts []wg.Option
	for _, a := range args {
		k, v, _ := strings.Cut(a, "=")
		switch k {
		case "listen":
			opts = append(opts, wg.Listen(atoi(v)))
		case "address":
			opts = append(opts, wg.Address(prefixes(v)...))
		case "mtu":
			opts = append(opts, wg.MTU(atoi(v)))
		default:
			usage()
		}
	}
	return opts
}

func peerOptions(args []string) ([]wg.PeerOption, error) {
	var opts []wg.PeerOption
	for _, a := range args {
		k, v, _ := strings.Cut(a, "=")
		switch k {
		case "endpoint":
			opts = append(opts, wg.Endpoint(v))
		case "allow":
			opts = append(opts, wg.Allow(prefixes(v)...))
		case "keepalive":
			d, err := time.ParseDuration(v)
			if err != nil {
				if n, aerr := strconv.Atoi(v); aerr == nil {
					d, err = time.Duration(n)*time.Second, nil
				}
			}
			if err != nil {
				return nil, fmt.Errorf("keepalive %q: 25s, or seconds", v)
			}
			opts = append(opts, wg.KeepAlive(d))
		case "psk":
			k, err := readKey(v)
			if err != nil {
				return nil, err
			}
			opts = append(opts, wg.PresharedKey(k))
		case "noroutes":
			opts = append(opts, wg.NoRoutes)
		default:
			usage()
		}
	}
	return opts, nil
}

func prefixes(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		p, err := netip.ParsePrefix(f)
		if err != nil {
			die(err)
		}
		out = append(out, p)
	}
	return out
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		die(err)
	}
	return n
}

// show prints the device as wg show does.
func show(d wg.Device) {
	fmt.Printf("interface: %s\n  public key: %s\n  listening port: %d\n", d.Name, d.Public, d.Listen)
	for _, p := range d.Peers {
		fmt.Printf("\npeer: %s\n", p.Public)
		if p.Preshared {
			fmt.Println("  preshared key: (hidden)")
		}
		if p.Endpoint.IsValid() {
			fmt.Printf("  endpoint: %s\n", p.Endpoint)
		}
		allowed := make([]string, len(p.Allowed))
		for i, a := range p.Allowed {
			allowed[i] = a.String()
		}
		fmt.Printf("  allowed ips: %s\n", cmp.Or(strings.Join(allowed, ", "), "(none)"))
		if !p.LastHandshake.IsZero() {
			fmt.Printf("  latest handshake: %s ago\n", time.Since(p.LastHandshake).Round(time.Second))
		}
		if p.Received > 0 || p.Sent > 0 {
			fmt.Printf("  transfer: %d B received, %d B sent\n", p.Received, p.Sent)
		}
		if p.KeepAlive > 0 {
			fmt.Printf("  persistent keepalive: every %s\n", p.KeepAlive)
		}
	}
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: wg key | psk | pub KEYFILE |\n"+
		"       up NAME KEYFILE [listen=PORT] [address=PREFIX,...] [mtu=N] |\n"+
		"       peer NAME PUBLICKEY [endpoint=HOST:PORT] [allow=PREFIX,...] [keepalive=25s] [psk=FILE] [noroutes] |\n"+
		"       remove NAME PUBLICKEY | show NAME | down NAME")
	os.Exit(2)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, err) // the module's errors name it
	os.Exit(1)
}
