# web

[![Go Reference](https://pkg.go.dev/badge/github.com/dmartsapp/go-net/web.svg)](https://pkg.go.dev/github.com/dmartsapp/go-net/web)

Checks HTTP and HTTPS URLs: whether a whole response arrives, what it says, how many bytes crossed the wire, and where the time went, per hop when redirects are followed. Part of [go-net](https://github.com/dmartsapp/go-net); what [shint](https://github.com/dmartsapp/shint)'s `web` command runs. The standard library is its only dependency.

```bash
go get github.com/dmartsapp/go-net/web@latest
```

```go
import "github.com/dmartsapp/go-net/web"

u, err := web.ParseURL("example.com") // no scheme: https://
c := &web.Checker{
	Count:    3,
	Timeout:  10 * time.Second,
	OnResult: func(r web.Result) { fmt.Println(r) },
}
results, err := c.Run(ctx, u)
fmt.Println(web.Summarize(results))
```

A response is a response whatever its status, as with curl without `-f`: a 404 or a 500 arrived. A refused connection, a timeout, a TLS failure, a failed lookup, or a body that ends early did not; `Result.Err` says which. A non-zero `Status` with an error means the response began but its body did not arrive in full.

Each `Result` carries:
- **The response:** `Status`, `Proto`, the response `Header`, and the `Body` when `KeepBody` asks for it, up to `MaxBody` bytes, with `BodyTruncated` when there was more.
- **The request:** `RequestHeader`, the headers as sent.
- **Bytes:** `BytesSent` and `BytesReceived` count everything that crossed the connections, inside TLS, every hop included.
- **Timing:** `Hops`, one per hop: the request, then each redirect followed. Each gives the time spent on DNS, connect, TLS, waiting for the first byte, and downloading, and whether the connection was reused.
- **`RedirectNotFollowed`:** where a redirect would have led, when it was the response.

The request is set by `Method`, `Header` (a `User-Agent` there replaces `DefaultUserAgent`, a `Host` sets the request's host), `Body` and `TLS` (CA certificates to trust, a client certificate, `InsecureSkipVerify`). `MaxRedirects` limits how many redirects are followed. `StayAtOrigin` keeps a request that carries credentials from following a redirect to another origin.

Runs work as in go-net's other modules:
- Requests start on time, over connections the run keeps open between them.
- `MaxInFlight` caps how many are under way at once.
- `FromEnd` makes them one at a time instead, each starting `Interval` after the previous one finished.
- Ctrl+C returns the requests that had finished.
- `Network` keeps to IPv4 or IPv6, and `Source` picks the address to connect from (go-net/iface gives one from an interface).

Requests go out over HTTP/1.1, directly, never through a proxy: a check is about the path from here.
