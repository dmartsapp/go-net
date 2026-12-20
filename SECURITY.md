# Security policy

go-net is a set of Go modules for checking and configuring networks - and, in the [Security](README.md#security-any-user-every-system) group, a small certificate authority ([ca](ca)) and the certificate check of [wg](wg). Below: which versions get fixes, how to report a vulnerability, how dependencies are handled and how go-net is watched. Back to the [README](README.md).

## Supported versions

Each module is versioned on its own (`ca/v0.6.0`, `ping/v0.3.2`, ...). **Fixes go into a new release of the module, after its latest tag.** Every module is at v0, so there are no backports: move to the module's latest version (`go get github.com/dmartsapp/go-net/<module>@latest`).

Older versions stay on the Go module proxy and are never deleted, so a program pinned to one keeps building - but they are not patched. A version found to be affected by a vulnerability is named in the advisory, with the version that fixes it.

## Reporting a vulnerability

Report it privately: **[Report a vulnerability](https://github.com/dmartsapp/go-net/security/advisories/new)** (GitHub's private reporting, on the repository's Security tab), or by email to farhansabbir@dmarts.app. Please do not open a public issue for a vulnerability that is not public yet.

Include the module and its version, what you ran, and what happened. You will get an answer in the report (or by email), and the fix is credited to you unless you ask otherwise.

A vulnerability that is already public - in go-net or in one of its dependencies - can go in an ordinary [issue](https://github.com/dmartsapp/go-net/issues).

## The certificate code

`ca`, `wg`'s `CheckCert` and `internal/pki` under both use Go's `crypto/x509` and `crypto/tls` for everything those already do - building and verifying chains, name constraints, key usages, host names - and add only what Go leaves out: a CA that issues and revokes, revocation lists checked on the receiving side, and certificates for WireGuard (X25519) keys. Know before you rely on it:

- **It is at v0 and has had no outside review.** A review comes before any v1.0.0 of `ca`.
- **Revocation is by CRL only**: no OCSP. A receiver is as current as the last list it fetched, and a list past its next update is refused, not trusted.
- **Keys are written unencrypted** (`Save`, `KeyPEM`), mode 0600: keep a CA's directory where only its owner can read it.

## Dependencies

The modules use the Go standard library and `golang.org/x/net` and `golang.org/x/sys` (the Go project); `ca` and `internal/pki` the standard library only, and `wg` the go-net modules it configures the machine with. `raft` also brings in `github.com/hashicorp/raft` and its dependencies. Each module's `go.mod` lists exactly what it uses.

- **Fixes are taken when they are published**: a module moves to a fixed Go release or dependency version in its next release, and at once - a patch release - when its code reaches the vulnerability.
- **Not liable for code we did not write.** go-net is provided "as is", without warranty of any kind, under its [MIT license](LICENSE). The Go toolchain, its standard library and the modules go-net uses are the work and responsibility of their own authors; we follow their advisories and take their fixes as above.

## How go-net is watched

| When | What is checked | What a finding does |
|---|---|---|
| Every change | `govulncheck`, golangci-lint with gosec, the tests (fuzz tests over their seeds), each module's exported API against its latest tag - for every module, on Linux, macOS and Windows | the change does not go in |
| Every change | every fuzz test on generated input, 10 seconds each (`make fuzz`; longer runs by hand) | the change does not go in; the failing input is kept as a seed with the fix |
| **Every day** (06:17 UTC) | `govulncheck` over every module, on `main` and at its latest tag - what a program importing go-net gets today | an issue per vulnerability go-net's code calls, and the maintainer is told |
| Any time | your private report (above) | an answer, a fix, an advisory |

The fuzz tests cover what go-net parses from others: netlink messages and the certificate code's keys, certificates, revocation lists, certificate requests and names.

## Advisories

None so far. Each advisory will be on the repository's [Security](https://github.com/dmartsapp/go-net/security/advisories) page, with the affected and fixed versions of each module.
