package dns

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// NormalizeName checks a host name and returns it fully qualified, with the
// trailing dot: "example.com" and "example.com." both give "example.com.", and
// "." (the root) stays ".". Case is kept: DNS compares names without regard
// to it.
//
// Labels are 1 to 63 characters and the whole name at most 253, without the
// trailing dot. Letters, digits, hyphens, underscores (SRV names start with
// them) and the wildcard * are accepted. Names in other scripts must be
// written in their xn-- (punycode) form; they are refused rather than sent as
// bytes no server would match. The error says which rule the name broke: an
// empty label (a leading dot, "a..b", or ""), a name or label too long, or a
// character that is not allowed.
func NormalizeName(s string) (string, error) {
	if s == "." {
		return ".", nil
	}
	name := strings.TrimSuffix(s, ".")
	if name == "" || strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid name %q: empty label", s)
	}
	if len(name) > 253 {
		return "", fmt.Errorf("invalid name: %d characters is longer than the 253 a DNS name can have", len(name))
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) > 63 {
			return "", fmt.Errorf("invalid name: the label %q is longer than 63 characters", label[:20]+"...")
		}
		for _, r := range label {
			switch {
			case r > 127:
				return "", fmt.Errorf("invalid name %q: internationalized names must be written in their xn-- (punycode) form", s)
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '*':
			default:
				return "", fmt.Errorf("invalid name %q: %q is not allowed in a DNS name", s, string(r))
			}
		}
	}
	return name + ".", nil
}

// ParseServer reads a DNS server written as text and returns its host (an
// address, or a name still to look up) and port, 53 unless given:
//
//	1.1.1.1          -> 1.1.1.1, 53
//	1.1.1.1:5353     -> 1.1.1.1, 5353
//	::1, [::1]       -> ::1, 53
//	[::1]:5353       -> ::1, 5353
//	dns.google:5353  -> dns.google, 5353
//
// It refuses a port outside 1 to 65535, an IPv6 address with a port but no
// brackets (ambiguous: write [address]:port), and an empty host or one with
// spaces or slashes. It does not look a name up; do that with [Lookup].
func ParseServer(s string) (host string, port uint16, err error) {
	port = 53
	if addr, perr := netip.ParseAddr(s); perr == nil { // an address on its own, a bare IPv6 one too
		return addr.String(), port, nil
	}
	host = s
	if h, p, serr := net.SplitHostPort(s); serr == nil {
		n, perr := strconv.ParseUint(p, 10, 16)
		if perr != nil || n == 0 {
			return "", 0, fmt.Errorf("invalid server %q: port must be between 1 and 65535", s)
		}
		host, port = h, uint16(n)
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	} else if strings.Contains(s, ":") {
		return "", 0, fmt.Errorf("invalid server %q: write an IPv6 address with a port as [address]:port", s)
	}
	if host == "" || strings.ContainsAny(host, " \t/") {
		return "", 0, fmt.Errorf("invalid server %q", s)
	}
	return host, port, nil
}
