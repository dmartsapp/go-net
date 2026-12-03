package dns

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestRecordFormats(t *testing.T) {
	caa := append([]byte{0, 5}, []byte("issueletsencrypt.org")...)
	for _, c := range []struct {
		rr   resource
		want string
	}{
		{aRR("example.com.", "192.0.2.1", 30), "192.0.2.1"},
		{resource{Header: rrHeader("example.com.", dnsmessage.TypeAAAA, 30), Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}}, "2001:db8::1"},
		{resource{Header: rrHeader("example.com.", dnsmessage.TypeMX, 30), Body: &dnsmessage.MXResource{Pref: 10, MX: nm("mail.example.com.")}}, "10 mail.example.com."},
		{resource{Header: rrHeader("_sip._tcp.example.com.", dnsmessage.TypeSRV, 30), Body: &dnsmessage.SRVResource{Priority: 1, Weight: 2, Port: 5060, Target: nm("sip.example.com.")}}, "1 2 5060 sip.example.com."},
		{soaRR("example.com.", 300), "ns1.example.com. hostmaster.example.com. 2026092101 7200 3600 1209600 300"},
		{resource{Header: rrHeader("example.com.", dnsmessage.TypeTXT, 30), Body: &dnsmessage.TXTResource{TXT: []string{"v=spf1 ", "~all"}}}, "v=spf1 ~all"},
		{resource{Header: rrHeader("example.com.", TypeCAA, 30), Body: &dnsmessage.UnknownResource{Type: TypeCAA, Data: caa}}, `0 issue "letsencrypt.org"`},
		{resource{Header: rrHeader("example.com.", 65, 30), Body: &dnsmessage.UnknownResource{Type: 65, Data: []byte{1, 2}}}, `\# 2 0102`},
		{ptrRR("1.2.0.192.in-addr.arpa.", "host.example."), "host.example."},
	} {
		if got := RecordOf(c.rr); got.Data != c.want {
			t.Errorf("%s: %q, want %q", TypeName(c.rr.Header.Type), got.Data, c.want)
		}
	}
	txt := RecordOf(resource{Header: rrHeader("example.com.", dnsmessage.TypeTXT, 30), Body: &dnsmessage.TXTResource{TXT: []string{"a", "b"}}})
	if len(txt.Strings) != 2 {
		t.Errorf("TXT strings %v", txt.Strings)
	}
	if bad := caaText([]byte{0, 9, 'x'}); !strings.HasPrefix(bad, `\# 3 `) {
		t.Errorf("malformed CAA: %q", bad)
	}
}

func TestTypesAndCodes(t *testing.T) {
	for _, name := range Types {
		ty, err := ParseType(strings.ToLower(name))
		if err != nil || TypeName(ty) != name {
			t.Errorf("%s: %v %v", name, TypeName(ty), err)
		}
	}
	if _, err := ParseType("AXFR"); err == nil || !strings.Contains(err.Error(), "supported: A, AAAA") {
		t.Errorf("AXFR: %v", err)
	}
	if TypeName(65) != "TYPE65" || RCodeName(dnsmessage.RCodeNameError) != "NXDOMAIN" || RCodeName(9) != "RCODE9" {
		t.Error("names of unknown types or codes")
	}
	if recs := Records([]resource{{Header: dnsmessage.ResourceHeader{Name: nm("."), Type: dnsmessage.TypeOPT}, Body: &dnsmessage.OPTResource{}}}); recs == nil || len(recs) != 0 {
		t.Errorf("a section of only OPT gave %v, want an empty list", recs)
	}
}

func TestNormalizeName(t *testing.T) {
	for in, want := range map[string]string{"example.com": "example.com.", "example.com.": "example.com.", ".": ".", "_sip._tcp.example.com": "_sip._tcp.example.com.", "*.example.com": "*.example.com."} {
		if got, err := NormalizeName(in); err != nil || got != want {
			t.Errorf("NormalizeName(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "a..b", ".a", "exa mple.com", "bücher.example", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 127) + "aa"} {
		if _, err := NormalizeName(bad); err == nil {
			t.Errorf("NormalizeName(%q) accepted", bad)
		}
	}
}

func TestParseServer(t *testing.T) {
	for _, c := range []struct {
		in   string
		host string
		port uint16
	}{
		{"1.1.1.1", "1.1.1.1", 53}, {"1.1.1.1:5353", "1.1.1.1", 5353}, {"::1", "::1", 53}, {"[::1]", "::1", 53},
		{"[::1]:5353", "::1", 5353}, {"dns.google", "dns.google", 53}, {"dns.google:5353", "dns.google", 5353},
	} {
		host, port, err := ParseServer(c.in)
		if err != nil || host != c.host || port != c.port {
			t.Errorf("ParseServer(%q) = %q %d %v", c.in, host, port, err)
		}
	}
	for _, bad := range []string{"", "1.1.1.1:0", "1.1.1.1:70000", "dns.google:x", "fe80::1:53x", "a b"} {
		if _, _, err := ParseServer(bad); err == nil {
			t.Errorf("ParseServer(%q) accepted", bad)
		}
	}
}

func TestHostsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	if err := os.WriteFile(path, []byte("# comment\n192.0.2.10 printer printer.lan # office\n2001:db8::10 printer\nbad line\n::ffff:192.0.2.10 printer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := hostsPath
	hostsPath = func() string { return path }
	t.Cleanup(func() { hostsPath = old })

	got := HostsFile("PRINTER.")
	if len(got) != 2 || got[0] != netip.MustParseAddr("192.0.2.10") || got[1] != netip.MustParseAddr("2001:db8::10") {
		t.Errorf("printer: %v", got)
	}
	if got := HostsFile("localhost"); len(got) != 2 {
		t.Errorf("localhost without an entry: %v", got)
	}
	if got := HostsFile("nothing"); len(got) != 0 {
		t.Errorf("nothing: %v", got)
	}

	a, err := HostsAnswer("printer", dnsmessage.TypeAAAA, HostsFile("printer"))
	if err != nil || a.Err() != nil || a.Transport != "hosts" || !a.Msg.Authoritative || len(a.Msg.Answers) != 1 || Records(a.Msg.Answers)[0].Data != "2001:db8::10" {
		t.Errorf("HostsAnswer: %+v %v", a, err)
	}
	if a, _ := HostsAnswer("printer", dnsmessage.TypeMX, HostsFile("printer")); a.Err() == nil {
		t.Error("an MX question was answered from the hosts file")
	}
}
