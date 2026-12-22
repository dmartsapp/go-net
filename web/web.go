// Package web checks HTTP and HTTPS URLs: whether a whole response arrives,
// what it says, how many bytes crossed the wire, and where the time went, per
// hop when redirects are followed. It is what shint's web command does.
//
//	c := &web.Checker{Count: 3, OnResult: func(r web.Result) { fmt.Println(r) }}
//	results, err := c.Run(ctx, u)
//	fmt.Println(web.Summarize(results))
//
// A response is a response whatever its status, as with curl without -f: a 404
// or a 500 arrived. A refused connection, a timeout, a TLS failure, a failed
// lookup or a body that ends early did not.
//
// Requests go out over HTTP/1.1, directly, never through a proxy: a check is
// about the path from here, and HTTP/1.1 keeps the byte counts the plain
// request and response (over TLS they are counted inside the encryption).
package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dmartsapp/go-net/web/internal/clock"
)

// Defaults for a Checker's zero fields.
const (
	// DefaultTimeout (10 seconds) limits each request, redirects and body
	// included, when [Checker.Timeout] is zero.
	DefaultTimeout = 10 * time.Second

	// DefaultInterval (1 second) is the time between Run's requests when
	// [Checker.Interval] is zero.
	DefaultInterval = time.Second

	// DefaultMaxInFlight (64) is how many of Run's requests may be under way
	// at once when [Checker.MaxInFlight] is zero.
	DefaultMaxInFlight = 64

	// DefaultMaxRedirects (10) is how many redirects a request follows when
	// [Checker.MaxRedirects] is zero; one more makes the request fail.
	DefaultMaxRedirects = 10

	// DefaultUserAgent ("go-net-web") is the User-Agent header sent when
	// [Checker.Header] has none.
	DefaultUserAgent = "go-net-web"
)

// Checker holds the settings for checking URLs. Its zero value is ready to use:
// a GET with User-Agent go-net-web, following up to 10 redirects
// ([DefaultMaxRedirects]), each request limited to 10 seconds
// ([DefaultTimeout]), and Run repeating once a second until the context
// ends. Neither Check nor Run changes it, so several goroutines can use one
// Checker at the same time.
type Checker struct {
	// Method is the request method. "" means GET.
	Method string

	// Header is sent with every request. A User-Agent in it replaces
	// DefaultUserAgent; a Host in it is the request's Host.
	Header http.Header

	// Body is sent with every request, with a Content-Length; nil sends
	// none. A 307 or 308 redirect sends it again; a 301, 302 or 303 turns the
	// request into a GET without it, as browsers do.
	Body []byte

	// TLS configures HTTPS: the CA certificates to trust (RootCAs), a client
	// certificate (Certificates), InsecureSkipVerify, ServerName. nil means
	// TLS 1.2 or newer, verified against the system's roots. It is cloned for
	// each connection, so it is not changed; ServerName, when empty, is the
	// URL's host.
	TLS *tls.Config

	// Timeout limits each request from start to finish: connecting, TLS, the
	// response and its whole body, every redirect included. Zero means
	// DefaultTimeout.
	Timeout time.Duration

	// MaxRedirects is how many redirects a request follows. Zero means
	// DefaultMaxRedirects; negative means none: the redirect is the response.
	MaxRedirects int

	// StayAtOrigin keeps a request from following a redirect to another
	// origin (scheme, host and port; http to https on the same host counts as
	// the same): the redirect is then the response. A request that carries
	// credentials, such as an Authorization or API-key header or a client
	// certificate, should not take them elsewhere.
	StayAtOrigin bool

	// KeepBody keeps the response body in Result.Body, up to MaxBody bytes.
	// Without it the body is read and thrown away; either way the whole body
	// is read, so the byte counts and the timing cover it.
	KeepBody bool

	// MaxBody is the most of the body KeepBody keeps, in bytes; 0 keeps all
	// of it, however large. Result.BodyTruncated says when the body was
	// longer. It must not be negative.
	MaxBody int64

	// Network "ip4" or "ip6" connects over that family only; "" or "ip" (or
	// any other value) uses either, as the system's dialer chooses.
	Network string

	// Source picks the local address to connect to each address from (see
	// go-net's iface module). With it, names are looked up here rather than by
	// the dialer, so that the address is known first.
	Source func(dst netip.Addr) (netip.Addr, error)

	// Count is how many requests Run makes to each URL. 0 means until the
	// context ends.
	Count int

	// Interval is the time from one of Run's requests to the next: requests
	// start on time, whether or not earlier ones have finished. Zero means
	// DefaultInterval; negative means no wait.
	Interval time.Duration

	// FromEnd measures Interval from the end of one request to the start of the
	// next instead of from start to start: Run makes one request at a time,
	// waits for it to finish, then waits Interval (and Jitter) before the
	// next. MaxInFlight does not apply. False: requests start on time and may
	// overlap.
	FromEnd bool

	// Jitter adds a random wait of up to this much to every interval.
	Jitter time.Duration

	// MaxInFlight is how many of Run's requests may be under way at once. Zero
	// means DefaultMaxInFlight; it must not be negative.
	MaxInFlight int

	// OnResult, if set, is called with each of Run's requests as soon as it
	// finishes, in the order they finish, on the goroutine that called Run.
	OnResult func(Result)
}

// Result is the outcome of one request.
type Result struct {
	Method string // the request's method
	URL    string // the URL asked for
	Seq    int    // which request to URL this was, from 1 (Check: 1)

	Start time.Time     // when the request began
	Took  time.Duration // until the body's end, or the failure

	// RequestHeader is what was sent with the first hop.
	RequestHeader http.Header

	// Status is the HTTP status of the response: of the last hop when
	// redirects were followed. 0 when no response arrived. With a non-nil Err,
	// a non-zero Status means the response began but its body did not arrive
	// in full.
	Status int
	Proto  string      // "HTTP/1.1"
	Header http.Header // the response's headers

	Body          []byte // with Checker.KeepBody: the body, or its first MaxBody bytes
	BodyTruncated bool   // the body was longer than MaxBody

	// BytesSent and BytesReceived are everything that crossed the connections
	// for this request, every hop included: request line, headers and body
	// out; status line, headers and body in. Over TLS they are counted inside
	// the encryption.
	BytesSent, BytesReceived int64

	// Hops is where the time went: the request, then each redirect followed.
	Hops []Hop

	// RedirectNotFollowed is where a redirect would have led, when it was the
	// response (StayAtOrigin, or a negative MaxRedirects).
	RedirectNotFollowed string

	// Err is nil when a whole response arrived, whatever its status.
	Err error
}

// Hop is where the time of one hop of a request went.
type Hop struct {
	URL    string
	Status int  // 0 when this hop got no response
	Reused bool // over a connection an earlier request had opened

	DNS      time.Duration // the name lookup (0: an address, or a reused connection)
	Connect  time.Duration // opening the TCP connection (0 on a reused one)
	TLS      time.Duration // the TLS handshake (0 for http://, or a reused connection)
	Wait     time.Duration // the request sent -> the first byte of the response
	Download time.Duration // the first byte -> the end of the body
	Total    time.Duration // the hop from start to end
}

// String formats r on one line, with the time in milliseconds:
//
//	GET https://example.com/: 200 OK (HTTP/1.1), 1256 bytes received in 123.456ms
//	GET https://example.com/big: 200 OK, response incomplete after 10000.000ms: <the error>
//	GET https://example.com/ failed after 3.210ms: <the error>
func (r Result) String() string {
	took := fmt.Sprintf("%.3fms", float64(r.Took)/float64(time.Millisecond))
	switch {
	case r.Err == nil:
		return fmt.Sprintf("%s %s: %d %s (%s), %d bytes received in %s", r.Method, r.URL, r.Status, http.StatusText(r.Status), r.Proto, r.BytesReceived, took)
	case r.Status != 0:
		return fmt.Sprintf("%s %s: %d %s, response incomplete after %s: %v", r.Method, r.URL, r.Status, http.StatusText(r.Status), took, r.Err)
	}
	return fmt.Sprintf("%s %s failed after %s: %v", r.Method, r.URL, took, r.Err)
}

// Check makes one request to u, following redirects as the Checker says, on
// a connection of its own that it closes after. It needs no privilege.
//
// Check never returns an error of its own: every outcome is in the [Result].
// Err is nil when a whole response arrived, whatever its status (a 404 or a
// 500 included); it is set for a failed lookup, a refused connection, a TLS
// failure, a timeout, a body that ended early, too many redirects ("stopped
// after N redirects"), a nil u, or a Method net/http refuses.
// [Checker.Timeout] limits the request; ctx ends it early, and its error is
// then the Result's. Check does not validate the Checker's fields as Run
// does: a Timeout that is not positive is DefaultTimeout.
func (c *Checker) Check(ctx context.Context, u *url.URL) Result {
	client := c.client()
	defer client.CloseIdleConnections()
	return c.do(ctx, client, u, 1)
}

func (c *Checker) client() *http.Client {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &http.Client{Timeout: timeout, Transport: c.transport(), CheckRedirect: c.checkRedirect}
}

func (c *Checker) do(ctx context.Context, client *http.Client, u *url.URL, seq int) (res Result) {
	method := c.Method
	if method == "" {
		method = http.MethodGet
	}
	res = Result{Method: method, Seq: seq, Start: time.Now()}
	if u == nil {
		res.Err = errors.New("web: no URL")
		return res
	}
	res.URL = u.String()
	var body io.Reader
	if c.Body != nil {
		body = bytes.NewReader(c.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, res.URL, body)
	if err != nil {
		res.Err = err
		return res
	}
	if c.Header != nil {
		req.Header = c.Header.Clone()
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", DefaultUserAgent)
	}
	res.RequestHeader = req.Header.Clone()
	if host := req.Header.Get("Host"); host != "" {
		req.Host = host // net/http sends req.Host, never a Host header
		req.Header.Del("Host")
	}
	st := &attempt{urls: []string{res.URL}}
	tctx := httptrace.WithClientTrace(context.WithValue(req.Context(), attemptKey{}, st), st.trace())
	req = req.WithContext(tctx)

	start := clock.Now()
	resp, err := client.Do(req)
	defer func() {
		res.Took = clock.Since(start)
		st.waitWritten(tctx, writeWait)
		res.BytesSent, res.BytesReceived = st.totals()
		res.Hops = st.hopTimes()
		res.RedirectNotFollowed = st.notFollowed()
	}()
	if err != nil {
		st.end(0)
		res.Err = err
		return res
	}
	defer func() { _ = resp.Body.Close() }()
	res.Status, res.Proto, res.Header = resp.StatusCode, resp.Proto, resp.Header
	if c.KeepBody {
		res.Body, res.BodyTruncated, err = readBody(resp.Body, c.MaxBody)
	} else {
		_, err = io.Copy(io.Discard, resp.Body)
	}
	if err != nil {
		st.end(0)
		res.Err = err
		return res
	}
	st.end(resp.StatusCode)
	return res
}

// readBody keeps at most max bytes of a body (0: all of it), and reads and
// throws away the rest.
func readBody(r io.Reader, max int64) (body []byte, truncated bool, err error) {
	if max <= 0 {
		body, err = io.ReadAll(r)
		return body, false, err
	}
	if body, err = io.ReadAll(io.LimitReader(r, max)); err != nil {
		return body, false, err
	}
	rest, err := io.Copy(io.Discard, r)
	return body, rest > 0, err
}

// checkRedirect is the client's redirect policy: at most MaxRedirects, and not
// to another origin with StayAtOrigin. A redirect not followed is the response.
func (c *Checker) checkRedirect(req *http.Request, via []*http.Request) error {
	st, _ := req.Context().Value(attemptKey{}).(*attempt)
	limit := c.MaxRedirects
	if limit == 0 {
		limit = DefaultMaxRedirects
	}
	stop := limit < 0 || c.StayAtOrigin && !SameOrigin(via[0].URL, req.URL)
	if stop {
		if st != nil {
			st.stopAt(req.URL.String())
		}
		return http.ErrUseLastResponse
	}
	if len(via) >= limit {
		return fmt.Errorf("stopped after %d redirects", limit)
	}
	if st != nil {
		st.redirected(req)
	}
	return nil
}

// SameOrigin reports whether a request may carry what it was given for the
// URL from (credentials, a client certificate) to the URL to, as
// [Checker.StayAtOrigin] decides for each redirect: true for the same scheme,
// host and port, or for the same host moving from http on port 80 to https on
// port 443. Hosts compare without regard to case or a trailing dot, and a
// missing port is the scheme's default; https to http is never the same
// origin. Neither URL may be nil.
func SameOrigin(from, to *url.URL) bool {
	if !strings.EqualFold(strings.TrimSuffix(from.Hostname(), "."), strings.TrimSuffix(to.Hostname(), ".")) {
		return false
	}
	fs, ts := strings.ToLower(from.Scheme), strings.ToLower(to.Scheme)
	fp, tp := effectivePort(fs, from.Port()), effectivePort(ts, to.Port())
	if fs == ts {
		return fp == tp
	}
	return fs == "http" && ts == "https" && fp == "80" && tp == "443"
}

func effectivePort(scheme, port string) string {
	if port != "" {
		return port
	}
	switch scheme {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// transport is an HTTP/1.1 transport that counts the bytes of every
// connection and connects as the Checker says. HTTPS connections are set up
// here, not by net/http, so the count sits inside TLS.
func (c *Checker) transport() *http.Transport {
	cfg := c.TLS
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Transport{
		TLSClientConfig: cfg,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := c.dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return newCountConn(conn), nil
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := c.dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			tc := cfg.Clone()
			if tc.ServerName == "" {
				if host, _, err := net.SplitHostPort(addr); err == nil {
					tc.ServerName = host
				}
			}
			conn := tls.Client(raw, tc)
			// net/http tells the trace about a handshake only when it does it.
			trace := httptrace.ContextClientTrace(ctx)
			if trace != nil && trace.TLSHandshakeStart != nil {
				trace.TLSHandshakeStart()
			}
			err = conn.HandshakeContext(ctx)
			if trace != nil && trace.TLSHandshakeDone != nil {
				trace.TLSHandshakeDone(conn.ConnectionState(), err)
			}
			if err != nil {
				_ = raw.Close()
				return nil, err
			}
			return newCountConn(conn), nil
		},
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     90 * time.Second,
	}
}

// dial opens a TCP connection to addr ("host:port"), of the family Network
// allows, from the address Source picks.
func (c *Checker) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	switch c.Network {
	case "ip4":
		network = "tcp4"
	case "ip6":
		network = "tcp6"
	}
	var d net.Dialer
	if c.Source == nil {
		return d.DialContext(ctx, network, addr)
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("web: invalid port in %q", addr)
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		ipNetwork := "ip" + strings.TrimPrefix(network, "tcp")
		trace := httptrace.ContextClientTrace(ctx)
		if trace != nil && trace.DNSStart != nil {
			trace.DNSStart(httptrace.DNSStartInfo{Host: host})
		}
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, ipNetwork, host)
		if trace != nil && trace.DNSDone != nil {
			found := make([]net.IPAddr, len(addrs))
			for i, a := range addrs {
				found[i] = net.IPAddr{IP: a.AsSlice(), Zone: a.Zone()}
			}
			trace.DNSDone(httptrace.DNSDoneInfo{Addrs: found, Err: err})
		}
		if err != nil {
			return nil, err
		}
	}
	firstErr := fmt.Errorf("web: %s has no address to connect to over %s", host, network)
	tried := false
	for _, a := range addrs {
		a = a.Unmap()
		if network == "tcp4" && !a.Is4() || network == "tcp6" && !a.Is6() {
			continue
		}
		dd := d
		src, err := c.Source(a)
		if err == nil && src.IsValid() {
			dd.LocalAddr = &net.TCPAddr{IP: src.Unmap().AsSlice(), Zone: src.Zone()}
		}
		if err == nil {
			family := "tcp6"
			if a.Is4() {
				family = "tcp4"
			}
			var conn net.Conn
			if conn, err = dd.DialContext(ctx, family, netip.AddrPortFrom(a, uint16(port)).String()); err == nil {
				return conn, nil
			}
		}
		if !tried {
			firstErr, tried = err, true
		}
	}
	return nil, firstErr
}

// afterWrite, when a test sets it, runs between a write and its count: the gap
// go-net#17 was about.
var afterWrite atomic.Pointer[func()]

// countConn counts the bytes that cross a connection, in each direction, and
// the writes running on it; wrote wakes waitWritten when one ends.
type countConn struct {
	net.Conn
	read, written atomic.Int64
	writing       atomic.Int32
	wrote         chan struct{}
}

func newCountConn(conn net.Conn) *countConn {
	return &countConn{Conn: conn, wrote: make(chan struct{}, 1)}
}

func (c *countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func (c *countConn) Write(p []byte) (int, error) {
	c.writing.Add(1)
	n, err := c.Conn.Write(p)
	if f := afterWrite.Load(); f != nil {
		(*f)()
	}
	c.written.Add(int64(n))
	c.writing.Add(-1)
	select {
	case c.wrote <- struct{}{}:
	default:
	}
	return n, err
}

// CloseWrite lets net/http half-close the connection, as it does when it
// leaves part of a request body unsent.
func (c *countConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Run makes Count requests to each URL, and returns every request's Result in
// the order they finished. Requests go round the URLs in turn, one starting
// every Interval, the first at once (with FromEnd, one at a time, each starting
// Interval after the previous one finished), over connections the run keeps open
// between them (Hop.Reused says when one was reused).
//
// When ctx ends first, Run stops starting requests, abandons the ones under
// way, and returns at once with those that had finished and ctx's error; the
// abandoned ones are left out.
//
// Any other error means nothing was requested: Count is negative; Timeout,
// Jitter, MaxInFlight or MaxBody is negative; urls is empty; or one of them is
// nil. Unlike ping, telnet and udp, a URL given twice is requested twice per
// round.
//
// With a Count, Run returns once every request has finished, with a nil error
// whatever the responses were.
func (c *Checker) Run(ctx context.Context, urls ...*url.URL) ([]Result, error) {
	switch {
	case c.Count < 0:
		return nil, fmt.Errorf("web: Count %d is negative", c.Count)
	case c.Timeout < 0 || c.Jitter < 0 || c.MaxInFlight < 0 || c.MaxBody < 0:
		return nil, errors.New("web: Timeout, Jitter, MaxInFlight and MaxBody must not be negative")
	case len(urls) == 0:
		return nil, errors.New("web: no URL to check")
	}
	for _, u := range urls {
		if u == nil {
			return nil, errors.New("web: a nil URL")
		}
	}
	interval := c.Interval
	if interval == 0 {
		interval = DefaultInterval
	}
	limit := c.MaxInFlight
	if limit <= 0 {
		limit = DefaultMaxInFlight
	}
	client := c.client()
	defer client.CloseIdleConnections()

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		r         Result
		abandoned bool
	}
	finished := make(chan outcome, limit)
	running := 0
	var results []Result
	collect := func(o outcome) {
		running--
		if o.abandoned {
			return
		}
		results = append(results, o.r)
		if c.OnResult != nil {
			c.OnResult(o.r)
		}
	}
	stop := func() ([]Result, error) {
		cancel()
		for running > 0 {
			collect(<-finished)
		}
		return results, ctx.Err()
	}

	next := time.Now()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	for seq := 1; c.Count == 0 || seq <= c.Count; seq++ {
		for _, u := range urls {
			for wait := time.Until(next); wait > 0; wait = time.Until(next) {
				timer.Reset(wait)
				select {
				case <-ctx.Done():
					return stop()
				case o := <-finished:
					collect(o)
				case <-timer.C:
				}
			}
			for running == limit {
				select {
				case <-ctx.Done():
					return stop()
				case o := <-finished:
					collect(o)
				}
			}
			if ctx.Err() != nil {
				return stop()
			}
			running++
			go func(u *url.URL, seq int) {
				r := c.do(reqCtx, client, u, seq)
				cut := r.Err != nil && reqCtx.Err() != nil && (errors.Is(r.Err, context.Canceled) || errors.Is(r.Err, context.DeadlineExceeded))
				finished <- outcome{r, cut}
			}(u, seq)
			if c.FromEnd { // one at a time: the wait starts when this one ends
				select {
				case <-ctx.Done():
					return stop()
				case o := <-finished:
					collect(o)
				}
				next = time.Now().Add(c.wait(interval))
				continue
			}
			if next = next.Add(c.wait(interval)); next.Before(time.Now()) {
				next = time.Now()
			}
		}
	}
	for running > 0 {
		select {
		case <-ctx.Done():
			return stop()
		case o := <-finished:
			collect(o)
		}
	}
	return results, nil
}

// ParseURL reads a URL to check, as typed: one without a scheme
// (example.com, 127.0.0.1:8080/status, //example.com) is https://; spaces
// around it are trimmed. Only http and https URLs are accepted, and a URL
// needs a host.
//
// The errors are written for a person to read: an empty string, a scheme
// written without its slashes ("https:example.com"), another scheme
// ("ftp://..."), a URL that net/url cannot parse, or one without a host.
func ParseURL(s string) (*url.URL, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return nil, errors.New("an empty URL: give one such as https://example.com/")
	}
	lower := strings.ToLower(raw)
	if !strings.Contains(raw, "://") {
		if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
			return nil, fmt.Errorf("invalid URL %q: write the scheme as http:// or https://", s)
		}
		raw = "https://" + strings.TrimPrefix(raw, "//")
	}
	u, err := url.Parse(raw)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("invalid URL %q: %v", s, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q in %q: only http:// and https:// URLs", u.Scheme, s)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("invalid URL %q: it has no host", s)
	}
	return u, nil
}

// wait is the time from one request to the next: interval (none when
// negative) and a random part of up to Jitter.
func (c *Checker) wait(interval time.Duration) time.Duration {
	d := max(interval, 0)
	if c.Jitter > 0 {
		d += rand.N(c.Jitter) //nolint:gosec // G404: jitter for a wait, not a secret
	}
	return d
}
