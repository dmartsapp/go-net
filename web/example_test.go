package web_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"time"

	"github.com/dmartsapp/go-net/web"
)

// Three requests, a second apart, and where each one's time went.
func Example() {
	u, err := web.ParseURL("example.com") // https:// when no scheme is given
	if err != nil {
		log.Fatal(err)
	}
	c := &web.Checker{Count: 3}
	results, err := c.Run(context.Background(), u)
	if err != nil {
		log.Fatal(err)
	}
	for _, r := range results {
		fmt.Println(r)
		for _, h := range r.Hops {
			fmt.Printf("  %s dns %s connect %s tls %s wait %s download %s\n", h.URL, h.DNS, h.Connect, h.TLS, h.Wait, h.Download)
		}
	}
	fmt.Println(web.Summarize(results))
}

func ExampleParseURL() {
	for _, s := range []string{"example.com", "http://127.0.0.1:8080/status", "ftp://example.com/"} {
		u, err := web.ParseURL(s)
		if err != nil {
			fmt.Println("refused:", s)
			continue
		}
		fmt.Println(u)
	}
	// Output:
	// https://example.com
	// http://127.0.0.1:8080/status
	// refused: ftp://example.com/
}

func ExampleSameOrigin() {
	from, _ := web.ParseURL("http://example.com/login")
	for _, s := range []string{"https://example.com/home", "https://example.com:8443/", "https://evil.example.net/"} {
		to, _ := web.ParseURL(s)
		fmt.Println(s, web.SameOrigin(from, to))
	}
	// Output:
	// https://example.com/home true
	// https://example.com:8443/ false
	// https://evil.example.net/ false
}

func ExampleChecker() {
	// A POST with a token, kept at its origin so the token goes nowhere else,
	// with the body of the response kept (its first 64 KiB).
	c := &web.Checker{
		Method:       http.MethodPost,
		Header:       http.Header{"Authorization": {"Bearer abc123"}, "Content-Type": {"application/json"}},
		Body:         []byte(`{"ping":true}`),
		StayAtOrigin: true,
		KeepBody:     true,
		MaxBody:      64 << 10,
		Timeout:      5 * time.Second,
	}
	u, _ := web.ParseURL("https://api.example.com/health")
	r := c.Check(context.Background(), u)
	fmt.Println(r.Status, string(r.Body))
}

// An HTTPS service with a private CA, and a client certificate.
func ExampleChecker_tls() {
	pemCA, err := os.ReadFile("/etc/pki/root.crt")
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemCA)
	client, err := tls.LoadX509KeyPair("/etc/pki/client.crt", "/etc/pki/client.key")
	if err != nil {
		log.Fatal(err)
	}
	c := &web.Checker{TLS: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{client}}}
	u, _ := web.ParseURL("https://internal.example.test/")
	fmt.Println(c.Check(context.Background(), u))
}

func ExampleChecker_Check() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
			return
		}
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	u, _ := web.ParseURL(srv.URL + "/old")
	c := &web.Checker{KeepBody: true}
	r := c.Check(context.Background(), u)
	fmt.Println(r.Status, string(r.Body), len(r.Hops), r.Err)
	// Output: 200 ok 2 <nil>
}

func ExampleChecker_Run() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	u, _ := web.ParseURL("https://example.com/")
	c := &web.Checker{FromEnd: true, Interval: 5 * time.Second, OnResult: func(r web.Result) { fmt.Println(r) }}
	results, err := c.Run(ctx, u) // until Ctrl+C
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
	fmt.Println(web.Summarize(results))
}

func ExampleHop() {
	u, _ := web.ParseURL("http://example.com/")
	var c web.Checker
	r := c.Check(context.Background(), u)
	for i, h := range r.Hops { // the request, then each redirect followed
		fmt.Printf("%d %s %d reused=%v total %s\n", i, h.URL, h.Status, h.Reused, h.Total)
	}
}

func ExampleResult() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Served-By", "example")
		w.WriteHeader(http.StatusTeapot)
	}))
	defer srv.Close()
	u, _ := web.ParseURL(srv.URL)
	var c web.Checker
	r := c.Check(context.Background(), u)
	fmt.Println(r.Method, r.Status, r.Proto, r.Header.Get("X-Served-By"), r.BytesReceived > 0, r.Err)
	// Output: GET 418 HTTP/1.1 example true <nil>
}

func ExampleResult_String() {
	r := web.Result{Method: "GET", URL: "https://example.com/", Seq: 1, Status: 200, Proto: "HTTP/2.0", BytesReceived: 1256, Took: 123456 * time.Microsecond}
	fmt.Println(r)
	// Output: GET https://example.com/: 200 OK (HTTP/2.0), 1256 bytes received in 123.456ms
}

func ExampleStats() {
	s := web.Summarize([]web.Result{
		{Status: 200, Took: 100 * time.Millisecond},
		{Status: 200, Took: 300 * time.Millisecond},
		{Status: 503, Took: 50 * time.Millisecond},
		{Err: context.DeadlineExceeded},
	})
	fmt.Println(s.Requests, s.Responses, s.Failed, s.Statuses[200], s.Statuses[503])
	// Output: 4 3 1 2 1
}

func ExampleSummarize() {
	u, _ := web.ParseURL("https://example.com/")
	c := &web.Checker{Count: 10, Interval: -1, MaxInFlight: 5}
	results, err := c.Run(context.Background(), u)
	if err != nil {
		log.Fatal(err)
	}
	s := web.Summarize(results)
	fmt.Printf("%d/%d answered, avg %s, max %s\n", s.Responses, s.Requests, s.Avg, s.Max)
}

func ExampleStats_String() {
	s := web.Summarize([]web.Result{{Status: 200, Took: 100 * time.Millisecond}, {Status: 404, Took: 300 * time.Millisecond}})
	fmt.Println(s)
	// Output: 2 requests, 2 responses, 0 failed, time min/avg/max/stddev 100.000/200.000/300.000/100.000 ms
}
