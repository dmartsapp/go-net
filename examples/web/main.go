// Command web checks a URL, as shint's web command does, built on go-net's web
// and iface modules:
//
//	go run ./web -c 3 -timing https://example.com/
//
// It runs until Ctrl+C with -c 0, and prints the statistics either way.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/dmartsapp/go-net/iface"
	"github.com/dmartsapp/go-net/web"
)

type headers []string

func (h *headers) String() string     { return strings.Join(*h, ", ") }
func (h *headers) Set(v string) error { *h = append(*h, v); return nil }

func main() {
	var hdrs headers
	count := flag.Int("c", 1, "requests (0: until Ctrl+C)")
	interval := flag.Duration("i", time.Second, "time between requests")
	timeout := flag.Duration("W", 10*time.Second, "how long each request may take")
	method := flag.String("X", "GET", "request method")
	data := flag.String("d", "", "request body")
	flag.Var(&hdrs, "H", `request header, "Name: value" (repeatable)`)
	insecure := flag.Bool("k", false, "do not verify the server's certificate")
	timing := flag.Bool("timing", false, "show where the time went, per hop")
	from := flag.String("I", "", "connect from this interface or local address")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(flag.CommandLine.Output(), "usage: web [flags] url")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	u, err := web.ParseURL(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "web:", err)
		os.Exit(2)
	}
	c := &web.Checker{Count: *count, Interval: *interval, Timeout: *timeout, Method: *method, Header: http.Header{}}
	if *data != "" {
		c.Body = []byte(*data)
	}
	for _, h := range hdrs {
		name, value, ok := strings.Cut(h, ":")
		if !ok {
			fmt.Fprintf(os.Stderr, "web: -H %q is not \"Name: value\"\n", h)
			os.Exit(2)
		}
		c.Header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	c.StayAtOrigin = len(hdrs) > 0 // headers may be credentials: keep them at their origin
	if *insecure {
		c.TLS = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- the -k flag asks for it
	}
	if *from != "" {
		ifc, err := iface.Find(*from)
		if err != nil {
			fmt.Fprintln(os.Stderr, "web: -I:", err)
			os.Exit(2)
		}
		c.Source = ifc.SourceFor
	}
	c.OnResult = func(r web.Result) {
		fmt.Println(r)
		if r.RedirectNotFollowed != "" {
			fmt.Println("  redirect not followed:", r.RedirectNotFollowed)
		}
		if *timing {
			for i, h := range r.Hops {
				fmt.Printf("  hop %d/%d %s status=%d reused=%v dns=%v connect=%v tls=%v wait=%v download=%v total=%v\n",
					i+1, len(r.Hops), h.URL, h.Status, h.Reused, h.DNS, h.Connect, h.TLS, h.Wait, h.Download, h.Total)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	results, err := c.Run(ctx, u)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "web:", err)
		os.Exit(2)
	}
	stats := web.Summarize(results)
	fmt.Printf("--- %s: %s\n", u, stats)
	if stats.Failed > 0 || stats.Requests == 0 {
		os.Exit(1)
	}
}
