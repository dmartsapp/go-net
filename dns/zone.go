package dns

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Zone is the DNS zone a name belongs to, and the zone's name servers.
type Zone struct {
	Name        string   // without the trailing dot: "example.com"
	Nameservers []string // host names, sorted, without the trailing dot
}

// NoZoneError is FindZone's error when neither the name nor any of its parents
// has name servers of its own (each answered, but none had NS records). Name
// is the name asked about.
type NoZoneError struct{ Name string }

// Error is "no name servers found for <Name> or any of its parent zones".
func (e *NoZoneError) Error() string {
	return "no name servers found for " + e.Name + " or any of its parent zones"
}

// maxZoneCandidates bounds the walk up a name's labels.
const maxZoneCandidates = 8

// FindZone works out which zone host belongs to, and its name servers. NS
// records exist only at a zone's apex (example.com has them, www.example.com
// does not), so the name and each of its parents are asked at once, and the
// closest one with name servers of its own is the zone. At most the name and
// its 7 closest parents are asked (8 names), enough for any real delegation. Only NS records owned by
// that very name count, which keeps an alias from borrowing the zone of the name
// it points to.
//
// The answer is decided as soon as every name closer than the first zone found
// has answered: the ones above cannot change it, so a slow lookup of the
// top-level domain does not hold it up.
//
// It returns nil and no error when host has no zone to look for: an IP address,
// a single label (localhost, a bare machine name) or a name under .localhost.
// Otherwise the error is a *NoZoneError, or why the name servers could not be
// asked. ctx bounds the whole lookup. What it reports is the delegation as the
// Client's servers serve it, not an authoritative (AA) answer.
func (c *Client) FindZone(ctx context.Context, host string) (*Zone, error) {
	candidates := zoneCandidates(host)
	if len(candidates) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		index int
		hosts []string
		err   error
	}
	results := make(chan result, len(candidates))
	for i, name := range candidates {
		go func() {
			hosts, err := c.nameservers(ctx, name)
			results <- result{i, hosts, err}
		}()
	}
	answered := make([]*result, len(candidates))
	var firstErr error
	for range candidates {
		r := <-results
		answered[r.index] = &r
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		for i := range answered {
			if answered[i] == nil {
				break // a closer name has not answered yet: too early to say
			}
			if len(answered[i].hosts) > 0 {
				return &Zone{Name: candidates[i], Nameservers: answered[i].hosts}, nil
			}
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, &NoZoneError{Name: candidates[0]}
}

// nameservers asks for the NS records at name and returns the hosts of those
// owned by exactly that name. A name that is not a zone apex (it does not exist,
// or exists without name servers of its own) has none, which is not an error: it
// is the usual answer on a walk up the labels.
func (c *Client) nameservers(ctx context.Context, name string) ([]string, error) {
	a, err := c.Query(ctx, name+".", dnsmessage.TypeNS)
	if err != nil {
		return nil, err
	}
	switch a.Msg.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, nil
	default:
		return nil, fmt.Errorf("the server answered with %s", RCodeName(a.Msg.RCode))
	}
	var hosts []string
	seen := map[string]bool{}
	for _, r := range a.Msg.Answers {
		ns, ok := r.Body.(*dnsmessage.NSResource)
		if !ok || !strings.EqualFold(strings.TrimSuffix(r.Header.Name.String(), "."), name) {
			continue
		}
		h := strings.ToLower(strings.TrimSuffix(ns.NS.String(), "."))
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	sort.Strings(hosts)
	return hosts, nil
}

// zoneCandidates lists host and its parents down to the top-level domain,
// closest first: www.example.co.uk gives www.example.co.uk, example.co.uk, co.uk
// and uk. It gives none for a name without a zone of its own to look for.
func zoneCandidates(host string) []string {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if _, err := netip.ParseAddr(name); err == nil || name == "" || !strings.Contains(name, ".") || strings.HasSuffix(name, ".localhost") {
		return nil
	}
	labels := strings.Split(name, ".")
	var out []string
	for i := 0; i < len(labels) && len(out) < maxZoneCandidates; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}
