package ca

import (
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"
)

// names are a certificate's names, sorted by kind.
type names struct {
	dns    []string
	ips    []net.IP
	emails []string
	uris   []*url.URL
}

func (n names) empty() bool {
	return len(n.dns)+len(n.ips)+len(n.emails)+len(n.uris) == 0
}

// sortNames tells names apart by their form: an IP address, an email address
// (with @), a URI (with ://), or else a DNS name - checked, lower-cased, a
// wildcard only as the whole first label.
func sortNames(in []string) (names, error) {
	var n names
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		switch {
		case isIP(s):
			a, _ := netip.ParseAddr(s)
			n.ips = append(n.ips, net.IP(a.Unmap().AsSlice()))
		case strings.Contains(s, "://"):
			u, err := url.Parse(s)
			if err != nil || u.Scheme == "" || u.Host == "" && u.Opaque == "" && u.Path == "" {
				return n, fmt.Errorf("ca: %q is not a URI", s)
			}
			n.uris = append(n.uris, u)
		case strings.Contains(s, "@"):
			a, err := mail.ParseAddress(s)
			if err != nil || a.Address != s {
				return n, fmt.Errorf("ca: %q is not an email address", s)
			}
			n.emails = append(n.emails, s)
		default:
			d := strings.ToLower(strings.TrimSuffix(s, "."))
			if !dnsName(d) {
				return n, fmt.Errorf("ca: %q is not a DNS name, an IP address, an email address or a URI", s)
			}
			n.dns = append(n.dns, d)
		}
	}
	return n, nil
}

func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil && !strings.Contains(s, "%")
}

// dnsName is whether d is a host name: labels of letters, digits, hyphens and
// underscores (internal names have them), none starting or ending with a
// hyphen, up to 63 each and 253 in all; "*" only as the whole first label of
// two or more.
func dnsName(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	labels := strings.Split(d, ".")
	for i, l := range labels {
		if l == "*" && i == 0 && len(labels) > 2 {
			continue
		}
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !labelChar(c) {
				return false
			}
		}
	}
	return true
}

// labelChar is a lower-case letter, a digit, a hyphen or an underscore.
func labelChar(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// constraints are what Permit asks, sorted by kind.
type constraints struct {
	dns    []string
	ips    []*net.IPNet
	emails []string
}

func (c constraints) empty() bool { return len(c.dns)+len(c.ips)+len(c.emails) == 0 }

func sortPermit(in []string) (constraints, error) {
	var c constraints
	for _, s := range in {
		s = strings.TrimSpace(s)
		switch {
		case s == "":
		case strings.Contains(s, "/"):
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return c, fmt.Errorf("ca: permit %q: %w", s, err)
			}
			p = p.Masked()
			c.ips = append(c.ips, &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())})
		case strings.HasPrefix(s, "@"):
			d := strings.ToLower(s[1:])
			if !dnsName(d) {
				return c, fmt.Errorf("ca: permit %q: not a mail domain", s)
			}
			c.emails = append(c.emails, d)
		default:
			d := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(s, "."), "."))
			if !dnsName(d) || strings.Contains(d, "*") {
				return c, fmt.Errorf("ca: permit %q: not a domain, a network (10.0.0.0/8) or a mail domain (@example.com)", s)
			}
			c.dns = append(c.dns, d)
		}
	}
	return c, nil
}
