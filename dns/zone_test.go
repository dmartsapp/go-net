package dns

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// zones answers NS questions from a table of zone apexes. Any other name is
// NOERROR without an answer (as a name below an apex is), unless it is in
// nxdomain. delay slows the answers for the names in it.
type zones struct {
	apexes   map[string][]string // owner -> name servers
	alias    map[string]string   // name -> the name it is a CNAME of
	nxdomain map[string]bool
	delay    map[string]time.Duration
}

func (z zones) client(t *testing.T) *Client {
	t.Helper()
	f := startFakeDNS(t, func(r request) [][]byte {
		q := r.msg.Questions[0]
		name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
		if d := z.delay[name]; d > 0 {
			time.Sleep(d)
		}
		if z.nxdomain[name] {
			return [][]byte{reply(r, dnsmessage.RCodeNameError, nil, nil)}
		}
		var answers []resource
		if target, ok := z.alias[name]; ok {
			// As a recursive resolver answers: the CNAME, then the target's records.
			answers = append(answers, resource{Header: rrHeader(name+".", dnsmessage.TypeCNAME, 60), Body: &dnsmessage.CNAMEResource{CNAME: nm(target + ".")}})
			name = target
		}
		for _, h := range z.apexes[name] {
			answers = append(answers, nsRR(name+".", h))
		}
		return [][]byte{reply(r, dnsmessage.RCodeSuccess, answers, nil)}
	})
	return &Client{Servers: []netip.AddrPort{f.addr}, Timeout: 2 * time.Second}
}

func TestFindZone(t *testing.T) {
	c := zones{
		apexes: map[string][]string{"example.co.uk": {"NS2.example.net.", "ns1.example.net.", "ns1.example.net."}, "co.uk": {"nsa.nic.uk."}, "target.example": {"ns.target.example."}},
		alias:  map[string]string{"alias.example.org": "target.example"},
	}.client(t)
	z, err := c.FindZone(context.Background(), "WWW.Example.co.uk.")
	if err != nil || z.Name != "example.co.uk" || strings.Join(z.Nameservers, ",") != "ns1.example.net,ns2.example.net" {
		t.Errorf("www.example.co.uk: %+v, %v", z, err)
	}
	// The alias's NS records belong to its target, not to alias.example.org.
	if z, err := c.FindZone(context.Background(), "alias.example.org"); z != nil || !errors.As(err, new(*NoZoneError)) {
		t.Errorf("alias: %+v, %v", z, err)
	}
}

func TestFindZoneSkipsNamesWithoutOne(t *testing.T) {
	c := &Client{Servers: []netip.AddrPort{closedPort(t)}}
	for _, host := range []string{"192.0.2.1", "::1", "localhost", "printer", "app.localhost", ""} {
		if z, err := c.FindZone(context.Background(), host); z != nil || err != nil {
			t.Errorf("%q: %+v, %v", host, z, err)
		}
	}
}

func TestFindZoneDoesNotWaitForParents(t *testing.T) {
	c := zones{
		apexes: map[string][]string{"example.com": {"ns1.example.com."}, "com": {"a.gtld-servers.net."}},
		delay:  map[string]time.Duration{"com": 3 * time.Second},
	}.client(t)
	start := time.Now()
	z, err := c.FindZone(context.Background(), "www.example.com")
	if err != nil || z.Name != "example.com" || time.Since(start) > 2*time.Second {
		t.Errorf("%+v, %v after %v", z, err, time.Since(start))
	}
}

func TestFindZoneErrors(t *testing.T) {
	c := zones{nxdomain: map[string]bool{"nope.invalid": true}}.client(t)
	var noZone *NoZoneError
	if _, err := c.FindZone(context.Background(), "nope.invalid"); !errors.As(err, &noZone) || noZone.Name != "nope.invalid" {
		t.Errorf("nothing to find: %v", err)
	}
	dead := &Client{Servers: []netip.AddrPort{closedPort(t)}, Timeout: time.Second}
	if _, err := dead.FindZone(context.Background(), "www.example.com"); !errors.As(err, new(*NoAnswerError)) {
		t.Errorf("no server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.FindZone(ctx, "www.example.com"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}
