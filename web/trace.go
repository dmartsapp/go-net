package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"math"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"github.com/dmartsapp/go-net/web/internal/clock"
)

// attemptKey carries a request's attempt in its context, so that the client's
// redirect policy, shared by every request, finds the right one.
type attemptKey struct{}

// attempt is what one request records as it goes: a hop per connection it asks
// for (so a followed redirect adds one), and the connections it used, for the
// byte counts. The trace hooks run on more than one goroutine.
type attempt struct {
	mu      sync.Mutex
	hops    []*hop
	urls    []string // the URL of each hop: the request's, then each redirect's
	spans   []span
	stopped string
}

// hop is the moments one hop passed through, as clock.Now values; zero means
// it did not happen.
type hop struct {
	url    string
	status int
	reused bool

	start, end                time.Duration
	dnsStart, dnsDone         time.Duration
	connectStart, connectDone time.Duration
	connectOK                 time.Duration
	tlsStart, tlsDone         time.Duration
	wrote, firstByte          time.Duration
}

// span is a connection a request used, and its counts when it got it: a
// reused connection already carried earlier requests.
type span struct {
	conn                      *countConn
	readBefore, writtenBefore int64
}

func (a *attempt) current(f func(h *hop)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n := len(a.hops); n > 0 {
		f(a.hops[n-1])
	}
}

func (a *attempt) trace() *httptrace.ClientTrace {
	now := clock.Now
	return &httptrace.ClientTrace{
		// A hop starts each time the client asks for a connection; a
		// redirected hop ends then (its body is read and closed by then).
		GetConn: func(string) {
			a.mu.Lock()
			defer a.mu.Unlock()
			t := now()
			if n := len(a.hops); n > 0 && a.hops[n-1].end == 0 {
				a.hops[n-1].end = t
			}
			h := &hop{start: t}
			if i := len(a.hops); i < len(a.urls) {
				h.url = a.urls[i]
			}
			a.hops = append(a.hops, h)
		},
		DNSStart: func(httptrace.DNSStartInfo) {
			a.current(func(h *hop) {
				if h.dnsStart == 0 {
					h.dnsStart = now()
				}
			})
		},
		DNSDone: func(httptrace.DNSDoneInfo) { a.current(func(h *hop) { h.dnsDone = now() }) },
		// A name with several addresses can be tried on more than one: connect
		// time runs from the first attempt to the one that worked.
		ConnectStart: func(_, _ string) {
			a.current(func(h *hop) {
				if h.connectStart == 0 {
					h.connectStart = now()
				}
			})
		},
		ConnectDone: func(_, _ string, err error) {
			a.current(func(h *hop) {
				if h.connectOK == 0 {
					h.connectDone = now()
					if err == nil {
						h.connectOK = h.connectDone
					}
				}
			})
		},
		TLSHandshakeStart: func() { a.current(func(h *hop) { h.tlsStart = now() }) },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { a.current(func(h *hop) { h.tlsDone = now() }) },
		GotConn: func(info httptrace.GotConnInfo) {
			a.mu.Lock()
			defer a.mu.Unlock()
			if n := len(a.hops); n > 0 {
				a.hops[n-1].reused = info.Reused
			}
			cc, ok := info.Conn.(*countConn)
			if !ok {
				return
			}
			for _, s := range a.spans {
				if s.conn == cc {
					return
				}
			}
			a.spans = append(a.spans, span{conn: cc, readBefore: cc.read.Load(), writtenBefore: cc.written.Load()})
		},
		WroteRequest: func(httptrace.WroteRequestInfo) { a.current(func(h *hop) { h.wrote = now() }) },
		GotFirstResponseByte: func() {
			a.current(func(h *hop) {
				if h.firstByte == 0 {
					h.firstByte = now()
				}
			})
		},
	}
}

// redirected names the next hop and records how the last one ended.
func (a *attempt) redirected(next *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.urls = append(a.urls, next.URL.String())
	if n := len(a.hops); n > 0 && next.Response != nil {
		a.hops[n-1].status = next.Response.StatusCode
	}
}

func (a *attempt) stopAt(location string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = location
}

func (a *attempt) notFollowed() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stopped
}

// end ends the last hop: with its response's status, or 0 where it failed.
func (a *attempt) end(status int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n := len(a.hops); n > 0 {
		if a.hops[n-1].end == 0 {
			a.hops[n-1].end = clock.Now()
		}
		if status != 0 {
			a.hops[n-1].status = status
		}
	}
}

// writeWait is the longest waitWritten waits: a write still running then is
// one the server stopped reading (it answered before taking the whole body).
const writeWait = time.Second

// waitWritten waits until no write is running on the connections the request
// used, for at most max or until ctx ends. net/http can return the response
// while its write goroutine, past the system call, has yet to count what it
// wrote (go-net#17): totals would then miss it. The server answers only once
// the request's bytes reach it, so by then the write is counted or running.
func (a *attempt) waitWritten(ctx context.Context, max time.Duration) {
	a.mu.Lock()
	conns := make([]*countConn, 0, len(a.spans))
	for _, s := range a.spans {
		conns = append(conns, s.conn)
	}
	a.mu.Unlock()
	timer := time.NewTimer(max)
	defer timer.Stop()
	for _, c := range conns {
		for c.writing.Load() > 0 {
			select {
			case <-c.wrote:
			case <-ctx.Done():
				return
			case <-timer.C:
				return
			}
		}
	}
}

func (a *attempt) totals() (sent, received int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.spans {
		sent += s.conn.written.Load() - s.writtenBefore
		received += s.conn.read.Load() - s.readBefore
	}
	return sent, received
}

func between(start, end time.Duration) time.Duration {
	if start == 0 || end == 0 || end < start {
		return 0
	}
	return end - start
}

func (a *attempt) hopTimes() []Hop {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Hop, 0, len(a.hops))
	for _, h := range a.hops {
		end := h.end
		if end == 0 {
			end = clock.Now()
		}
		hop := Hop{
			URL: h.url, Status: h.status, Reused: h.reused,
			DNS:      between(h.dnsStart, h.dnsDone),
			Connect:  between(h.connectStart, h.connectDone),
			TLS:      between(h.tlsStart, h.tlsDone),
			Wait:     between(h.wrote, h.firstByte),
			Download: between(h.firstByte, end),
			Total:    between(h.start, end),
		}
		if h.reused {
			// net/http may start dialing for a request and then hand it an idle
			// connection that came free meanwhile: that dial's lookup, connect
			// and handshake were not this request's.
			hop.DNS, hop.Connect, hop.TLS = 0, 0, 0
		}
		out = append(out, hop)
	}
	return out
}

// Stats sums up a run.
type Stats struct {
	Requests  int         // requests that finished
	Responses int         // whole responses, whatever their status
	Failed    int         // requests without a whole response
	Statuses  map[int]int // responses by status

	// Times of the responses (StdDev is the population standard deviation).
	// Zero when there were none.
	Min, Avg, Max, StdDev time.Duration
}

// Summarize sums up the results of a run, such as [Checker.Run] returns:
// a result with a nil Err is a response, counted under its status in
// Statuses, and its Took is in the times; the rest are failed. Results for
// several URLs are summed together. Summarize of no results has no requests
// and an empty (not nil) Statuses.
func Summarize(results []Result) Stats {
	s := Stats{Statuses: map[int]int{}}
	var sum float64
	for _, r := range results {
		s.Requests++
		if r.Err != nil {
			s.Failed++
			continue
		}
		s.Responses++
		s.Statuses[r.Status]++
		if s.Responses == 1 || r.Took < s.Min {
			s.Min = r.Took
		}
		s.Max = max(s.Max, r.Took)
		sum += float64(r.Took)
	}
	if s.Responses == 0 {
		return s
	}
	mean := sum / float64(s.Responses)
	var squares float64
	for _, r := range results {
		if r.Err == nil {
			d := float64(r.Took) - mean
			squares += d * d
		}
	}
	s.Avg = time.Duration(mean)
	s.StdDev = time.Duration(math.Sqrt(squares / float64(s.Responses)))
	return s
}

// String formats s on one line, with times in milliseconds:
//
//	3 requests, 3 responses, 0 failed, time min/avg/max/stddev 98.120/110.034/131.481/13.981 ms
//
// The time part is left out when there were no responses.
func (s Stats) String() string {
	out := fmt.Sprintf("%d requests, %d responses, %d failed", s.Requests, s.Responses, s.Failed)
	if s.Responses > 0 {
		ms := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
		out += fmt.Sprintf(", time min/avg/max/stddev %.3f/%.3f/%.3f/%.3f ms", ms(s.Min), ms(s.Avg), ms(s.Max), ms(s.StdDev))
	}
	return out
}
