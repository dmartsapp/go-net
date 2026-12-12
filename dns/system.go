package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// SystemServers lists the DNS servers this machine is configured with, in the
// order the system uses them, each with its port (53 unless configured
// otherwise), without repeats. It asks Go's own resolver which servers it
// would use, by giving it a dial function that only writes the addresses down:
// that works the same on Linux, macOS and Windows, wherever the configuration
// lives, and sends nothing. It reads the configuration afresh on each call.
//
// It takes at most 2 seconds, less if ctx ends first, and fails only when no
// server is configured at all.
func SystemServers(ctx context.Context) ([]netip.AddrPort, error) { return systemServers(ctx) }

// systemServers is SystemServers; tests replace it.
var systemServers = func(ctx context.Context) ([]netip.AddrPort, error) {
	var mu sync.Mutex
	var found []netip.AddrPort
	seen := map[netip.AddrPort]bool{}
	probe := &net.Resolver{PreferGo: true, Dial: func(_ context.Context, _, address string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if ap, err := netip.ParseAddrPort(address); err == nil && !seen[ap] {
			seen[ap] = true
			found = append(found, ap)
		}
		return nil, errors.New("go-net: reading the resolver configuration")
	}}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, _ = probe.LookupHost(probeCtx, "go-net-resolver-probe.invalid.")
	mu.Lock()
	defer mu.Unlock()
	if len(found) == 0 {
		return nil, errors.New("no DNS servers are configured on this machine")
	}
	return append([]netip.AddrPort(nil), found...), nil
}

// hostsPath is where the hosts file is; tests replace it.
var hostsPath = func() string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

// HostsFile returns the addresses the system's hosts file gives name
// (/etc/hosts; on Windows %SystemRoot%\System32\drivers\etc\hosts), in the
// file's order, without repeats, IPv4-mapped addresses as IPv4. name matches
// without regard to case or a trailing dot. The file is read on every call,
// so a change to it is seen at once.
//
// "localhost" always has 127.0.0.1 and ::1, even when the file has no entry
// for it or cannot be read. Another name the file does not have, or a file
// that cannot be read, gives nil.
func HostsFile(name string) []netip.Addr {
	clean := strings.TrimSuffix(name, ".")
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) {
		a = a.Unmap()
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if data, err := os.ReadFile(hostsPath()); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			a, err := netip.ParseAddr(fields[0])
			if err != nil {
				continue
			}
			for _, h := range fields[1:] {
				if strings.EqualFold(strings.TrimSuffix(h, "."), clean) {
					add(a)
					break
				}
			}
		}
	}
	if strings.EqualFold(clean, "localhost") {
		add(netip.MustParseAddr("127.0.0.1"))
		add(netip.MustParseAddr("::1"))
	}
	return out
}

// HostsAnswer makes the [Answer] a server would give for addresses found in
// the hosts file (see [HostsFile]), so a program can show them the same way:
// authoritative, NOERROR, one record with TTL 0 for each address of t's
// family (A or AAAA; another type, or addresses of the other family, get no
// records, which [Answer.Err] reports as a [*NoRecordsError]). Its Transport is
// "hosts" and its Server is the zero value. The error is [NormalizeName]'s for
// an invalid name.
func HostsAnswer(name string, t Type, addrs []netip.Addr) (*Answer, error) {
	fq, err := NormalizeName(name)
	if err != nil {
		return nil, err
	}
	dnsName, err := dnsmessage.NewName(fq)
	if err != nil {
		return nil, fmt.Errorf("invalid name %q: %w", name, err)
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{Response: true, Authoritative: true, RCode: dnsmessage.RCodeSuccess},
		Questions: []dnsmessage.Question{{Name: dnsName, Type: t, Class: dnsmessage.ClassINET}},
	}
	for _, a := range addrs {
		a = a.Unmap()
		h := dnsmessage.ResourceHeader{Name: dnsName, Type: t, Class: dnsmessage.ClassINET}
		switch {
		case t == dnsmessage.TypeA && a.Is4():
			msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a.As4()}})
		case t == dnsmessage.TypeAAAA && a.Is6():
			msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	return &Answer{Name: fq, Type: t, Msg: msg, Transport: "hosts"}, nil
}
