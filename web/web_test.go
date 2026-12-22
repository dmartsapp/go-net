package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// app is a test server's handler: /ok, /status/N, /echo (method, headers,
// body), /big, /slow, /redirect?to=, /loop, /short (a body that ends early).
func app() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "hello") })
	mux.HandleFunc("/status/{code}", func(w http.ResponseWriter, r *http.Request) {
		var code int
		_, _ = fmt.Sscan(r.PathValue("code"), &code)
		w.WriteHeader(code)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "%s %s ua=%s x=%s body=%s", r.Method, r.Host, r.UserAgent(), r.Header.Get("X-Test"), body)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, strings.Repeat("x", 10000)) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	mux.HandleFunc("/short", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "only ten b")
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
		}
	})
	return mux
}

func TestResponse(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	r := (&Checker{}).Check(context.Background(), mustURL(t, srv.URL+"/ok"))
	if r.Err != nil || r.Status != 200 || r.Proto != "HTTP/1.1" || r.Method != "GET" || r.Body != nil {
		t.Fatalf("%+v", r)
	}
	if r.BytesSent <= 0 || r.BytesReceived <= int64(len("hello")) || r.Took <= 0 || r.RequestHeader.Get("User-Agent") != DefaultUserAgent {
		t.Errorf("counts or headers: %+v", r)
	}
	if len(r.Hops) != 1 || r.Hops[0].Connect <= 0 || r.Hops[0].Total <= 0 || r.Hops[0].Status != 200 || r.Hops[0].Reused || r.Hops[0].TLS != 0 {
		t.Errorf("hops %+v", r.Hops)
	}
	if !strings.Contains(r.String(), ": 200 OK (HTTP/1.1)") {
		t.Errorf("String() = %q", r.String())
	}
}

func TestStatusIsAResponse(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	for _, code := range []int{404, 500} {
		if r := (&Checker{}).Check(context.Background(), mustURL(t, fmt.Sprintf("%s/status/%d", srv.URL, code))); r.Err != nil || r.Status != code {
			t.Errorf("%d: %+v", code, r)
		}
	}
}

func TestRequestSettings(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	c := &Checker{Method: "POST", Body: []byte("payload"), KeepBody: true,
		Header: http.Header{"X-Test": {"yes"}, "User-Agent": {"shint/4.6.0"}, "Host": {"virtual.example"}}}
	r := c.Check(context.Background(), mustURL(t, srv.URL+"/echo"))
	if r.Err != nil || string(r.Body) != "POST virtual.example ua=shint/4.6.0 x=yes body=payload" {
		t.Fatalf("%q, %v", r.Body, r.Err)
	}
	if r.RequestHeader.Get("Host") != "virtual.example" {
		t.Errorf("request header %v", r.RequestHeader)
	}
}

func TestBodyLimit(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	r := (&Checker{KeepBody: true, MaxBody: 100}).Check(context.Background(), mustURL(t, srv.URL+"/big"))
	if r.Err != nil || len(r.Body) != 100 || !r.BodyTruncated || r.BytesReceived < 10000 {
		t.Errorf("len %d truncated %v received %d err %v", len(r.Body), r.BodyTruncated, r.BytesReceived, r.Err)
	}
	r = (&Checker{KeepBody: true}).Check(context.Background(), mustURL(t, srv.URL+"/big"))
	if len(r.Body) != 10000 || r.BodyTruncated {
		t.Errorf("whole body: len %d truncated %v", len(r.Body), r.BodyTruncated)
	}
}

func TestRedirects(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	r := (&Checker{}).Check(context.Background(), mustURL(t, srv.URL+"/redirect?to=/ok"))
	if r.Err != nil || r.Status != 200 || len(r.Hops) != 2 || r.Hops[0].Status != 302 || r.Hops[1].Status != 200 || r.RedirectNotFollowed != "" {
		t.Fatalf("%+v", r)
	}
	if r.Hops[1].URL != srv.URL+"/ok" || !r.Hops[1].Reused {
		t.Errorf("second hop %+v", r.Hops[1])
	}

	r = (&Checker{MaxRedirects: -1}).Check(context.Background(), mustURL(t, srv.URL+"/redirect?to=/ok"))
	if r.Err != nil || r.Status != 302 || r.RedirectNotFollowed != srv.URL+"/ok" {
		t.Errorf("no redirects: %+v", r)
	}

	r = (&Checker{MaxRedirects: 3}).Check(context.Background(), mustURL(t, srv.URL+"/loop"))
	if r.Err == nil || !strings.Contains(r.Err.Error(), "stopped after 3 redirects") {
		t.Errorf("a loop: %v", r.Err)
	}
}

func TestStayAtOrigin(t *testing.T) {
	other := httptest.NewServer(app())
	defer other.Close()
	srv := httptest.NewServer(app())
	defer srv.Close()
	target := other.URL + "/ok"
	u := mustURL(t, srv.URL+"/redirect?to="+url.QueryEscape(target))

	r := (&Checker{StayAtOrigin: true}).Check(context.Background(), u)
	if r.Err != nil || r.Status != 302 || r.RedirectNotFollowed != target {
		t.Errorf("another origin: %+v", r)
	}
	if r := (&Checker{}).Check(context.Background(), u); r.Status != 200 {
		t.Errorf("without StayAtOrigin: %+v", r)
	}
	same := mustURL(t, srv.URL+"/redirect?to=/ok")
	if r := (&Checker{StayAtOrigin: true}).Check(context.Background(), same); r.Status != 200 {
		t.Errorf("same origin: %+v", r)
	}
}

func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		from, to string
		want     bool
	}{
		{"https://a.example/x", "https://A.example./y", true},
		{"http://a.example/", "https://a.example/", true},
		{"http://a.example:8080/", "https://a.example/", false},
		{"https://a.example/", "http://a.example/", false},
		{"https://a.example/", "https://b.example/", false},
		{"https://a.example/", "https://a.example:8443/", false},
	} {
		if got := SameOrigin(mustURL(t, c.from), mustURL(t, c.to)); got != c.want {
			t.Errorf("%s -> %s: %v", c.from, c.to, got)
		}
	}
}

func TestTLS(t *testing.T) {
	srv := httptest.NewTLSServer(app())
	defer srv.Close()
	u := mustURL(t, srv.URL+"/ok")
	if r := (&Checker{}).Check(context.Background(), u); r.Err == nil || r.Status != 0 {
		t.Errorf("a certificate nobody vouches for was accepted: %+v", r)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	r := (&Checker{TLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}).Check(context.Background(), u)
	if r.Err != nil || r.Status != 200 || len(r.Hops) != 1 || r.Hops[0].TLS <= 0 {
		t.Errorf("trusted: %+v", r)
	}
}

func TestIncompleteBody(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	r := (&Checker{}).Check(context.Background(), mustURL(t, srv.URL+"/short"))
	if r.Err == nil || r.Status != 200 || !strings.Contains(r.String(), "response incomplete") {
		t.Errorf("%+v", r)
	}
}

func TestTimeout(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	start := time.Now()
	r := (&Checker{Timeout: 200 * time.Millisecond}).Check(context.Background(), mustURL(t, srv.URL+"/slow"))
	if r.Err == nil || r.Status != 0 || time.Since(start) > 2*time.Second {
		t.Errorf("%+v after %v", r, time.Since(start))
	}
}

func TestRun(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	var seen []Result
	c := &Checker{Count: 3, Interval: 20 * time.Millisecond, OnResult: func(r Result) { seen = append(seen, r) }}
	results, err := c.Run(context.Background(), mustURL(t, srv.URL+"/a"), mustURL(t, srv.URL+"/b"))
	if err != nil || len(results) != 6 || len(seen) != 6 || hits.Load() != 6 {
		t.Fatalf("Run = %d results, %v, %d hits", len(results), err, hits.Load())
	}
	reused := 0
	for _, r := range results {
		if r.Hops[0].Reused {
			reused++
		}
	}
	if reused == 0 {
		t.Error("the run never reused a connection")
	}
	s := Summarize(results)
	if s.Requests != 6 || s.Responses != 6 || s.Statuses[200] != 6 || s.Min <= 0 || !strings.HasPrefix(s.String(), "6 requests, 6 responses, 0 failed") {
		t.Errorf("stats %+v %q", s, s.String())
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	results, err := (&Checker{Interval: 50 * time.Millisecond}).Run(ctx, mustURL(t, srv.URL+"/slow"))
	if !errors.Is(err, context.Canceled) || len(results) != 0 || time.Since(start) > 2*time.Second {
		t.Fatalf("Run = %v, %v after %v", results, err, time.Since(start))
	}
}

func TestSourceAndNetwork(t *testing.T) {
	srv := httptest.NewServer(app())
	defer srv.Close()
	port := mustURL(t, srv.URL).Port()
	picked := 0
	c := &Checker{Source: func(dst netip.Addr) (netip.Addr, error) {
		picked++
		return netip.MustParseAddr("127.0.0.1"), nil
	}, Network: "ip4"}
	r := c.Check(context.Background(), mustURL(t, "http://localhost:"+port+"/ok"))
	if r.Err != nil || r.Status != 200 || picked == 0 || r.Hops[0].DNS <= 0 {
		t.Errorf("by name, with a Source: %+v (picked %d)", r, picked)
	}
	boom := errors.New("no such interface")
	c.Source = func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, boom }
	if r := c.Check(context.Background(), mustURL(t, srv.URL+"/ok")); !errors.Is(r.Err, boom) {
		t.Errorf("Source error: %v", r.Err)
	}
	if r := (&Checker{Network: "ip6"}).Check(context.Background(), mustURL(t, srv.URL+"/ok")); r.Err == nil {
		t.Error("an IPv4 address was reached over IPv6 only")
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	u := mustURL(t, "http://127.0.0.1:1/")
	for name, c := range map[string]struct {
		c    Checker
		urls []*url.URL
	}{
		"no URL":         {Checker{}, nil},
		"nil URL":        {Checker{}, []*url.URL{nil}},
		"negative count": {Checker{Count: -1}, []*url.URL{u}},
		"negative body":  {Checker{MaxBody: -1}, []*url.URL{u}},
	} {
		if results, err := c.c.Run(context.Background(), c.urls...); err == nil || results != nil {
			t.Errorf("%s: Run = %v, %v", name, results, err)
		}
	}
}

func TestParseURL(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":              "https://example.com",
		"127.0.0.1:8080/status":    "https://127.0.0.1:8080/status",
		"http://example.com/x?y=1": "http://example.com/x?y=1",
		"  https://example.com/  ": "https://example.com/",
		"//example.com/path":       "https://example.com/path",
	} {
		if u, err := ParseURL(in); err != nil || u.String() != want {
			t.Errorf("ParseURL(%q) = %v, %v; want %s", in, u, err, want)
		}
	}
	for _, bad := range []string{"", "http:/example.com", "ftp://example.com", "https://", "https://exa mple.com"} {
		if _, err := ParseURL(bad); err == nil {
			t.Errorf("ParseURL(%q) accepted", bad)
		}
	}
}

// A request handed an idle connection while a dial for it was under way did
// not spend that dial's time.
func TestReusedHopHasNoDialTimes(t *testing.T) {
	a := &attempt{hops: []*hop{{start: 1, end: 100, dnsStart: 2, dnsDone: 5, connectStart: 5, connectDone: 9, tlsStart: 9, tlsDone: 20, wrote: 30, firstByte: 50, reused: true}}}
	h := a.hopTimes()[0]
	if h.DNS != 0 || h.Connect != 0 || h.TLS != 0 || h.Wait != 20 || h.Download != 50 || h.Total != 99 {
		t.Errorf("%+v", h)
	}
	a.hops[0].reused = false
	if h := a.hopTimes()[0]; h.DNS != 3 || h.Connect != 4 || h.TLS != 11 {
		t.Errorf("a new connection: %+v", h)
	}
}

// TestRunFromEnd checks that with FromEnd a run makes one request at a time and
// waits Interval after each one ends: every request here takes 60ms (its
// Source sleeps), and Interval is shorter than that, so starts timed from
// start to start would overlap.
func TestRunFromEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	const slow, interval = 60 * time.Millisecond, 20 * time.Millisecond
	var mu sync.Mutex
	var calls []time.Time
	var inFlight, most int
	source := func(netip.Addr) (netip.Addr, error) {
		mu.Lock()
		calls = append(calls, time.Now())
		inFlight++
		most = max(most, inFlight)
		mu.Unlock()
		time.Sleep(slow)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return netip.Addr{}, nil
	}
	c := &Checker{Count: 2, Interval: interval, FromEnd: true, Source: source}
	results, err := c.Run(context.Background(), mustURL(t, srv.URL+"/a"), mustURL(t, srv.URL+"/b"))
	if err != nil || len(results) != 4 {
		t.Fatalf("Run = %d results, %v", len(results), err)
	}
	if most != 1 {
		t.Errorf("%d requests at once, want 1", most)
	}
	for i := 1; i < len(calls); i++ {
		if gap := calls[i].Sub(calls[i-1]); gap < slow+interval {
			t.Errorf("request %d started %v after the one before, want at least %v (its time plus Interval)", i+1, gap, slow+interval)
		}
	}
}

// A check measures the direct path: the transport never goes through a proxy,
// whatever HTTP_PROXY and friends say.
func TestTransportNeverUsesAProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	if tr := new(Checker).transport(); tr.Proxy != nil {
		t.Error("the transport has a Proxy function: HTTP_PROXY would be honoured")
	}
}

// answerFirst is a server that sends its response as soon as the request's
// first bytes arrive, then reads the rest of the request's header and reports
// how many bytes it read - unless hold is set: then it reads nothing more.
func answerFirst(t *testing.T, hold bool) (addr string, got <-chan int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan int, 1)
	done := make(chan struct{})
	t.Cleanup(func() { close(done); _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		read := buf[:n:n]
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		if hold {
			<-done
			return
		}
		for !strings.Contains(string(read), "\r\n\r\n") {
			n, err := conn.Read(buf)
			read = append(read, buf[:n]...)
			if err != nil {
				break
			}
		}
		ch <- len(read)
	}()
	return ln.Addr().String(), ch
}

// go-net#17: the response can come back before the write goroutine counts the
// request. A pause between the write and its count makes that certain.
func TestBytesSentCountsARequestAnsweredBeforeItsCount(t *testing.T) {
	pause := func() { time.Sleep(100 * time.Millisecond) }
	afterWrite.Store(&pause)
	defer afterWrite.Store(nil)
	addr, got := answerFirst(t, false)
	r := (&Checker{}).Check(context.Background(), mustURL(t, "http://"+addr+"/"))
	if r.Err != nil || r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if n := <-got; r.BytesSent != int64(n) {
		t.Errorf("BytesSent = %d, the server read %d", r.BytesSent, n)
	}
}

// A request the server answers without reading leaves net/http writing it: the
// result waits writeWait at most, with what was written by then.
func TestAnUnreadUploadDoesNotHoldTheResult(t *testing.T) {
	addr, _ := answerFirst(t, true)
	body := make([]byte, 64<<20)
	start := time.Now()
	r := (&Checker{Method: "POST", Body: body}).Check(context.Background(), mustURL(t, "http://"+addr+"/"))
	if took := time.Since(start); took > writeWait+3*time.Second {
		t.Errorf("took %v", took)
	}
	if r.Err != nil || r.Status != 200 {
		t.Fatalf("%+v", r)
	}
	if r.BytesSent <= 0 || r.BytesSent >= int64(len(body)) {
		t.Errorf("BytesSent = %d of a %d-byte body the server never read", r.BytesSent, len(body))
	}
}
