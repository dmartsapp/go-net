package dns

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/dmartsapp/go-net/dns/internal/clock"
)

// DefaultInterval is the time between a Reverser's lookups when
// Reverser.Interval is zero.
const DefaultInterval = time.Second

// Reverser looks up the names of addresses (their PTR records), Count times
// each: what shint's rdns command does. Its zero value is ready to use: it asks
// the system's resolver. Neither Lookup nor Run changes it, so several
// goroutines can use one Reverser at the same time.
type Reverser struct {
	// Count is how many lookups Run makes of each address. 0 means until the
	// context ends.
	Count int

	// Interval is the time between the end of one of Run's lookups and the
	// start of the next: lookups are made one at a time, in turn. Zero means
	// DefaultInterval; negative means no wait.
	Interval time.Duration

	// Jitter adds a random wait of up to this much to every interval.
	Jitter time.Duration

	// Timeout limits each lookup. Zero means DefaultTimeout.
	Timeout time.Duration

	// Resolver is the system resolver to ask, with its Source; nil means the
	// zero Resolver.
	Resolver *Resolver

	// Client, when set, asks its DNS servers for the PTR records directly,
	// instead of the system's resolver: dig -x @server.
	Client *Client

	// OnResult, if set, is called with each of Run's lookups as soon as it
	// finishes, on the goroutine that called Run.
	OnResult func(ReverseResult)
}

// ReverseResult is the outcome of one reverse lookup.
type ReverseResult struct {
	Addr   netip.Addr     // the address looked up
	Query  string         // the name its PTR records are under: ReverseName(Addr)
	Seq    int            // which lookup of Addr this was, from 1 (Lookup: 1)
	Names  []string       // the names Addr maps back to, fully qualified
	Server netip.AddrPort // with Reverser.Client: the server that answered
	Start  time.Time      // when the lookup began
	Took   time.Duration  // how long it took
	Err    error          // nil when Addr has at least one name
}

// String formats r on one line.
func (r ReverseResult) String() string {
	took := fmt.Sprintf("%.3fms", float64(r.Took)/float64(time.Millisecond))
	if r.Err != nil {
		return fmt.Sprintf("%s (%s) failed after %s: %v", r.Addr, r.Query, took, r.Err)
	}
	return fmt.Sprintf("%s (%s) %v in %s", r.Addr, r.Query, r.Names, took)
}

// Lookup makes one reverse lookup of addr. A missing PTR record is an error, as
// with Resolver.Reverse; names that come with an error about records dropped as
// malformed are a success.
func (r *Reverser) Lookup(ctx context.Context, addr netip.Addr) ReverseResult {
	addr = addr.Unmap()
	res := ReverseResult{Addr: addr, Seq: 1, Start: time.Now()}
	if !addr.IsValid() {
		res.Err = errors.New("dns: no address to look up")
		return res
	}
	res.Query = ReverseName(addr)
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := clock.Now()
	if r.Client != nil {
		res.Names, res.Server, res.Err = r.askServers(ctx, res.Query)
	} else {
		resolver := r.Resolver
		if resolver == nil {
			resolver = &Resolver{}
		}
		res.Names, res.Err = resolver.Reverse(ctx, addr)
	}
	res.Took = clock.Since(start)
	if len(res.Names) > 0 {
		res.Err = nil
	}
	return res
}

// askServers asks the Client's servers for the PTR records under query: every
// PTR record in the answer counts, including those reached through a CNAME
// (classless delegation, RFC 2317).
func (r *Reverser) askServers(ctx context.Context, query string) ([]string, netip.AddrPort, error) {
	a, err := r.Client.Query(ctx, query, dnsmessage.TypePTR)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	var names []string
	for _, rr := range a.Msg.Answers {
		if ptr, ok := rr.Body.(*dnsmessage.PTRResource); ok {
			names = append(names, ptr.PTR.String())
		}
	}
	if len(names) == 0 {
		return nil, a.Server, a.Err()
	}
	return names, a.Server, nil
}

// Run makes Count lookups of each address, one at a time, in turn (the first of
// each, then the second of each, ...), and returns every lookup's result in that
// order. When ctx ends first, Run returns at once with the lookups that had
// finished and ctx's error; one it cut off is left out. Any other error means
// nothing was looked up. Addresses given more than once are looked up once.
func (r *Reverser) Run(ctx context.Context, addrs ...netip.Addr) ([]ReverseResult, error) {
	switch {
	case r.Count < 0:
		return nil, fmt.Errorf("dns: Count %d is negative", r.Count)
	case r.Timeout < 0, r.Jitter < 0:
		return nil, errors.New("dns: Timeout and Jitter must not be negative")
	case len(addrs) == 0:
		return nil, errors.New("dns: no address to look up")
	}
	var list []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		if !a.IsValid() {
			return nil, errors.New("dns: the zero netip.Addr is not an address")
		}
		if a = a.Unmap(); !seen[a] {
			seen[a] = true
			list = append(list, a)
		}
	}
	interval := r.Interval
	if interval == 0 {
		interval = DefaultInterval
	}
	var results []ReverseResult
	first := true
	for seq := 1; r.Count == 0 || seq <= r.Count; seq++ {
		for _, a := range list {
			if !first {
				wait := max(interval, 0)
				if r.Jitter > 0 {
					wait += rand.N(r.Jitter)
				}
				if !sleep(ctx, wait) {
					return results, ctx.Err()
				}
			}
			first = false
			if err := ctx.Err(); err != nil {
				return results, err
			}
			res := r.Lookup(ctx, a)
			if res.Err != nil && ctx.Err() != nil {
				return results, ctx.Err() // cut off: it neither found names nor failed
			}
			res.Seq = seq
			results = append(results, res)
			if r.OnResult != nil {
				r.OnResult(res)
			}
		}
	}
	return results, nil
}

// sleep waits d, or until ctx ends: false when it ended.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ReverseStats sums up a Reverser's run.
type ReverseStats struct {
	Lookups  int // lookups that finished
	Resolved int // lookups that found at least one name

	// Times of the lookups that found names (StdDev is the population standard
	// deviation). Zero when none did.
	Min, Avg, Max, StdDev time.Duration
}

// SummarizeReverse sums up the results of a Reverser's run.
func SummarizeReverse(results []ReverseResult) ReverseStats {
	var s ReverseStats
	var sum float64
	for _, r := range results {
		s.Lookups++
		if r.Err != nil {
			continue
		}
		s.Resolved++
		if s.Resolved == 1 || r.Took < s.Min {
			s.Min = r.Took
		}
		s.Max = max(s.Max, r.Took)
		sum += float64(r.Took)
	}
	if s.Resolved == 0 {
		return s
	}
	mean := sum / float64(s.Resolved)
	var squares float64
	for _, r := range results {
		if r.Err == nil {
			d := float64(r.Took) - mean
			squares += d * d
		}
	}
	s.Avg = time.Duration(mean)
	s.StdDev = time.Duration(math.Sqrt(squares / float64(s.Resolved)))
	return s
}

// String formats s on one line.
func (s ReverseStats) String() string {
	out := fmt.Sprintf("%d lookups, %d resolved, %d failed", s.Lookups, s.Resolved, s.Lookups-s.Resolved)
	if s.Resolved > 0 {
		ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
		out += fmt.Sprintf(", time min/avg/max/stddev %.3f/%.3f/%.3f/%.3f ms", ms(s.Min), ms(s.Avg), ms(s.Max), ms(s.StdDev))
	}
	return out
}
