# ca

```go
import "github.com/dmartsapp/go-net/ca"
```

A small certificate authority. It makes a root CA, intermediates under it, keys and end certificates. It signs requests made elsewhere after checking them, revokes certificates, and publishes revocation lists. Everything it writes is plain PEM (PKCS#8 keys, X.509 certificates, CRLs) that openssl and every TLS stack read, so the files work for people who do not use go-net.

It has no dependencies outside the standard library and needs no privileges.

## A CA in three lines

A name is all a certificate needs.

```go
root, err := ca.NewRoot("dmarts root CA")                        // ECDSA P-384, 10 years
inter, err := root.NewIntermediate("dmarts issuing CA")          // ECDSA P-384, 5 years
cert, err := inter.Issue("api.dmarts.app", ca.Also("10.0.0.5"))  // ECDSA P-256, 90 days, its own new key

srv := &http.Server{TLSConfig: cert.ServerTLS()}                  // the certificate, the intermediate, the key
client := &http.Client{Transport: &http.Transport{TLSClientConfig: cert.ClientTLS()}} // trusts the root
```

Keep the root offline once it has made the intermediate: the intermediate signs day to day, and the root is needed only to make or replace intermediates.

## Keys

Only a handful, all strong. Nothing weaker is made, signed for or accepted: no RSA under 3072 bits, no SHA-1, no other curves, no ML-DSA-44.

| `Key(...)` | | Use it for |
| --- | --- | --- |
| `P256` | ECDSA P-256, SHA-256 | **the default for end certificates**: every TLS stack and browser |
| `P384` | ECDSA P-384, SHA-384 | **the default for CAs** |
| `P521` | ECDSA P-521, SHA-512 | the strongest curve; browsers do not take it in TLS |
| `Ed25519` | Ed25519 | small and fast, for internal services; browsers do not take it |
| `MLDSA65` | ML-DSA-65 (FIPS 204) | post-quantum; TLS 1.3 only; OpenSSL 3.5 or newer reads it |
| `MLDSA87` | ML-DSA-87 (FIPS 204) | post-quantum, the strongest set; as `MLDSA65` |
| `RSA4096` | RSA 4096 bits, SHA-384 | legacy clients that know nothing newer |
| `X25519` | X25519, key agreement only | WireGuard's key: never made here and never a CA's, as it cannot sign - certified with `IssueFor` (below) |

A CA's algorithm and its certificates' are independent: a P-384 intermediate can issue ML-DSA certificates, and the other way round. `ParseAlgorithm("ML-DSA-65")` reads the names a config file might use ("P256", "p-384", "Ed25519", "MLDSA87", "RSA-4096", ...).

## Options

Every one is optional.

| Option | Default | For |
| --- | --- | --- |
| `Key(a)` | `P384` for a CA, `P256` otherwise | the new key's algorithm |
| `Valid(d)` | `RootLife` 10 years (3650 days), `IntermediateLife` 5 years (1825 days), `CertLife` 90 days, `CRLLife` 7 days | how long it is valid, from when it is made (it also starts an hour early, for slow clocks); a certificate never outlives its issuer |
| `Also(names...)` | none | more names besides the first |
| `ServerOnly`, `ClientOnly` | both | what an end certificate is for |
| `Permit(names...)` | anything | the names a CA may sign for (name constraints) |
| `MaxPathLen(n)` | 1 under a root, 0 under an intermediate | how many intermediates may follow a CA |
| `Subject(pkix.Name)` | the name only | organisation, unit, country, ...; its common name, if set, is the certificate's (otherwise the first name is). For Kubernetes: the common name is the user, the organisations the groups |
| `AsCA` | an end certificate | `Sign` makes an intermediate from a request |

## Names

A certificate's names are told apart by their form:

| Form | Example | Goes in as |
| --- | --- | --- |
| an address | `10.0.0.5`, `2001:db8::5` | an IP address |
| has `://` | `spiffe://dmarts.app/api` | a URI |
| has `@` | `ops@dmarts.app` | an email address |
| the rest | `api.dmarts.app`, `*.dmarts.app` | a DNS name: lower-cased, the trailing dot dropped; `*` only as the whole first label |

A malformed name is refused, not passed along.

`Permit` takes domains (`dmarts.app`, which covers the domain and everything under it), networks (`10.0.0.0/8`) and email domains (`@dmarts.app`). It is written into the CA's certificate as name constraints. The CA refuses to sign outside them, every TLS stack enforces them too, and an intermediate can only narrow its issuer's.

**Each kind is limited only when you name one of that kind.** `Permit("dmarts.app")` limits DNS names, but IP addresses and email addresses stay unlimited; `Permit("dmarts.app", "10.0.0.0/8", "@dmarts.app")` limits all three. URIs are never limited.

```go
root, err := ca.NewRoot("dmarts root CA", ca.Permit("dmarts.app", "10.0.0.0/8"))
_, err = inter.Issue("example.com") // refused: not permitted by any constraint
```

## Requests: keys that never leave their machine

The machine that will use the certificate makes its own key and a request. The CA signs the request.

```go
// On the machine:
key, err := ca.NewKey()                                       // P256 unless Key says
csr, err := ca.NewRequest(key, "web.dmarts.app", ca.Also("www.dmarts.app"))

// At the CA:
cert, err := inter.Sign(csr)                                  // PEM or DER
```

`Sign` checks the request's signature, that its key is one listed above, that its names are well formed, and that this CA may sign for them. It takes the subject, the names and the key from the request, and nothing else: the CA decides the lifetime, the usage and whether the certificate is a CA. A request asking for CA rights through its extensions gets an end certificate. With `AsCA`, `Sign` makes an intermediate, but only from a CA whose path length allows one.

Requests from openssl sign the same way:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout web.key \
  -subj /CN=web.dmarts.app -addext subjectAltName=DNS:web.dmarts.app -out web.csr
```

## Kubernetes users

Kubernetes takes a client certificate's common name as the user and its organizations as the user's groups. A request for one is an ordinary request, made with a new key that stays on the user's machine. Never use a CA's key for it: the certificate would carry the CA's public key, and using it would mean handing the CA's private key to kubectl.

```go
key, err := ca.NewKey()                                       // P-256: every Kubernetes version takes it
csr, err := ca.NewRequest(key, "farhan",                      // CN: the user
	ca.Subject(pkix.Name{Organization: []string{"devsecops"}})) // O: its groups
kp, err := ca.KeyPEM(key)                                     // farhan.key, 0600; csr to farhan.csr
```

The API server trusts client certificates only from its own client CA (`--client-ca-file`), so the cluster signs the request, not a CA of yours. What the certificate may do is set there too, in `usages`, not in the request; `kubernetes.io/kube-apiserver-client` needs `client auth`:

```bash
cat <<EOF | kubectl apply -f -
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: farhan
spec:
  request: $(base64 < farhan.csr | tr -d '\n')
  signerName: kubernetes.io/kube-apiserver-client
  usages: ["client auth"]
  expirationSeconds: 7776000   # 90 days
EOF
kubectl certificate approve farhan
kubectl get csr farhan -o jsonpath='{.status.certificate}' | base64 -d > farhan.crt
kubectl config set-credentials farhan --client-certificate=farhan.crt --client-key=farhan.key --embed-certs
```

From a Go program, client-go's [`util/certificate/csr`](https://pkg.go.dev/k8s.io/client-go/util/certificate/csr) does the same: `RequestCertificateWithContext` creates the request from `csr` and `key`, and `WaitForCertificate` returns the certificate once it is approved. ca does not wrap it, so it stays free of Kubernetes' dependencies.

A name like `farhan` is also a valid host name, so the request carries it as a DNS name as well; Kubernetes ignores that. `system:node:worker1` and other names with a colon are the common name only.

## WireGuard keys

A WireGuard key is X25519: it cannot sign, so it cannot make a request either. `IssueFor` certifies the public key it is handed, for a name and the peer's tunnel address. The certificate's only key usage is key agreement, so it is no TLS certificate. A peer checks it with [wg](../wg)'s `CheckCert`, which takes the key and the addresses from it.

```go
// On the peer: wg.NewKey(), and send the public half - key.Public().ECDH().
cert, err := inter.IssueFor("peer-a", pub, ca.Also("10.9.0.2"))   // 90 days; no Key: the peer has it
err = cert.Save("pki/peers", ca.Names("peer-a.crt", ""))             // peer-a.crt, to send back
```

There is no proof of possession: an X25519 key cannot sign a request, so whoever hands the key over has to be trusted, as with WireGuard's own peer setup. The private key never leaves the peer. A key that can sign is refused: `Sign` certifies it, from a request that proves its holder has the key.

Go's `x509` does not make certificates for X25519 keys. `IssueFor` makes the certificate with a stand-in key, puts the X25519 key in its place and signs it again with the CA's key, then checks it like every certificate it signs. openssl reads and verifies the result.

## Files

```go
err = root.Save("pki/root")       // ca.crt, ca.key, and crl.pem once anything is revoked
err = inter.Save("pki/issuing")
err = cert.Save("pki/certs")      // cert.crt (certificate, intermediate, root) and cert.key

inter, err = ca.Load("pki/issuing")
cert, err = ca.LoadCert("pki/certs")
```

Keys are written readable by their owner only (0600), even over an older file that was not, and missing folders are made readable by their owner only (0700). ML-DSA keys load in either PKCS#8 form, seed only or openssl's seed and expanded key. For the second, the expanded key must be the seed's.

`Names` gives other names, and `CRLFile` a CA's revocation list another name, so `Load` reads what other tools write:

```go
mk, err := ca.Load(caroot, ca.Names("rootCA.pem", "rootCA-key.pem"))       // caroot: what mkcert -CAROOT prints
demo, err := ca.Load("demoCA", ca.Names("cacert.pem", "private/cakey.pem"))   // openssl's
web, err := ca.LoadCert("certs", ca.Names("web.pem", "web-key.pem"))           // cfssl's
api, err := ca.LoadCert("", ca.Names("/etc/ssl/certs/api.pem", "/etc/ssl/private/api.key"))
```

| | Without options | `Names(cert, key)` | `CRLFile(name)` |
| --- | --- | --- | --- |
| `Load`, `Authority.Save` (root, intermediate) | `ca.crt`, `ca.key`, `crl.pem` | both needed: a CA needs its key | its revocation list |
| `LoadCert`, `Cert.Save` (end certificate) | `cert.crt`, `cert.key` | an empty key name: the certificate alone | an error: a certificate has no CRL |

A relative name is in the directory given, and may be in a folder under it; an absolute name is used as it is. `Load` refuses an end certificate and `LoadCert` a CA's. `Load` with no CRL file there starts the CA with nothing revoked; a CA that did revoke certificates, loaded without its CRL, forgets them.

`Save` replaces only what is its own. Before writing anything, it refuses when:

- the certificate file holds a certificate for other names (the same certificate again, or a renewal for the same names, is replaced);
- the key file holds another key, with no certificate beside it;
- the CRL file is another CA's, even when this CA has revoked nothing - `Load` refuses that file too.

So a second CA or certificate in one directory needs `Names`, and a second CA also `CRLFile`:

```go
err = root.Save("pki", ca.Names("root.crt", "root.key"))                                // and crl.pem
err = inter.Save("pki", ca.Names("inter.crt", "inter.key"), ca.CRLFile("inter.crl"))
err = api.Save("pki/certs", ca.Names("api.crt", "api.key"))
err = web.Save("pki/certs", ca.Names("web.crt", "web.key"))
```

An `Authority`'s `Key` is a `crypto.Signer`, so a key in an HSM or a cloud KMS works too: `&ca.Authority{Cert: cert, Key: signer}` issues, signs and makes CRLs. `Save` cannot write such a key, so keep the certificate with `ca.CertPEM`.

For openssl users, the files are what they expect:

```bash
openssl x509 -in pki/certs/cert.crt -noout -text
openssl verify -CAfile pki/root/ca.crt -untrusted pki/issuing/ca.crt -verify_hostname api.dmarts.app pki/certs/cert.crt
openssl crl -in pki/issuing/crl.pem -CAfile pki/issuing/ca.crt -noout
```

## Bundling as .p12 / .pfx

Go's standard library cannot write PKCS#12 (`golang.org/x/crypto/pkcs12` only reads it and is frozen), so ca does not either. [go-pkcs12](https://pkg.go.dev/software.sslmate.com/src/go-pkcs12) does both, and a `Cert` already holds everything it needs:

```go
import "software.sslmate.com/src/go-pkcs12"

pfx, err := pkcs12.Modern2023.Encode(cert.Key, cert.Leaf, cert.Chain, password)
if err != nil {
	return err
}
err = os.WriteFile("pki/certs/api.p12", pfx, 0o600)
```

| Encoder | Protection | Opens in |
| --- | --- | --- |
| `Modern2023` | AES-256, PBKDF2 and HMAC with SHA-256 | **use this one**: OpenSSL 1.1.1 or newer, macOS's `/usr/bin/openssl`, Java 12 or newer, Windows Server 2019 or newer |
| `Modern2026` | as `Modern2023`, but the integrity check is PBMAC1 | OpenSSL 3.4 or newer and Java 26 or newer only; macOS Keychain and `/usr/bin/openssl` refuse it |
| `Legacy` | 3DES, SHA-1 | only for an importer that refuses `Modern2023`, such as an old Windows or Java |

- Bundle an end certificate, not a CA. A `.p12` of a CA's key lets whoever opens it issue certificates everything under that root trusts. To have a machine trust the root, give it `ca.crt`, without a key.
- The password is the only protection the key has once the file leaves the machine, and these encoders stretch it only 2048 times, so a word a person picks can be guessed. Use a random one, such as `openssl rand -hex 16`, and send it another way than the file.
- The key types matter as much as the encoder. macOS's `/usr/bin/openssl` (LibreSSL) opens P-256, P-384, P-521 and RSA bundles, but not Ed25519 or ML-DSA ones; OpenSSL 3.5 or newer opens all of them. For a bundle that goes to a desktop or a phone, use `P256`.
- A certificate signed from a request has no `Key` here: the bundle is made where the key is.

Reading one back gives the same three parts:

```go
key, leaf, chain, err := pkcs12.DecodeChain(pfx, password)
if err != nil {
	return err
}
signer, ok := key.(crypto.Signer)
if !ok {
	return errors.New("the bundle's key cannot sign")
}
cert := &ca.Cert{Leaf: leaf, Chain: chain, Key: signer}
err = root.CheckCert(cert, ca.Host("api.dmarts.app"))
```

## TLS

| | |
| --- | --- |
| `cert.ServerTLS()` | a server's config: the certificate, the intermediates, the key |
| `cert.ClientTLS()` | a client's config: trusts the certificate's root; shows the certificate when the server asks |
| `cert.MutualTLS()` | either side of mutual TLS: shows the certificate and takes only peers from the same root. go-net's [raft](../raft) takes it as `Config.TLS` |
| `cert.TLS()` | a `tls.Certificate`, for a config of your own |
| `a.Pool()` | a pool with the CA's root, to trust it elsewhere |

ML-DSA certificates set TLS 1.3 as the minimum, because TLS 1.2 cannot carry them; the rest allow TLS 1.2.

Go's TLS checks the chain and the dates but never revocation, so these configs accept a revoked certificate until it expires. To refuse one, add `Revocations` (see [On the receiving side](#on-the-receiving-side)).

## Revocation

```go
err = inter.Revoke(cert.Leaf.SerialNumber)
err = inter.Check(cert.Leaf)           // ca.ErrRevoked, ca.ErrExpired; also checks the chain
crl, err := inter.CRL()                // PEM, valid CRLLife: publish it, and make a new one before then
err = inter.Save("pki/issuing")        // keeps the revocations, in crl.pem
```

Each CRL has a number one higher than the last, and the number carries over through `Save` and `Load`.

`Check` is the check every receiver of the certificate makes - its chain, its dates and revocation - with the CA's own revocations in place of a published CRL. Revoking an intermediate refuses everything under it:

```go
err = root.Revoke(inter.Cert.SerialNumber)
err = root.Check(cert.Leaf, inter.Cert) // ca.ErrRevoked: issued under a revoked CA
```

A CA knows only its own revocations: one made by an intermediate under it, or by the CA above it, is in that CA's CRL - which `CheckCert` takes.

`CheckCert` checks a whole `Cert` - the chain comes with it (`Issue`, `Sign` and `LoadCert` fill it in) - and takes the lists of the CAs under this one:

```go
err = root.CheckCert(cert)                    // the chain, the dates, the root's own revocations at every level
err = root.CheckCert(cert, ca.CRL(issuingList)) // and the certificates the issuing CA revoked
err = root.CheckCert(cert,
	ca.Usage(x509.ExtKeyUsageServerAuth),         // it may be a TLS server's
	ca.Host("api.example.test"))                  // for this host
```

`Usage` and `Host` work on both `CheckCert`s, the CA's and the receiver's. Without them, any use and any name pass.

| | |
| --- | --- |
| the certificate, or a CA above it, has expired or is not valid yet | `ErrExpired`, naming which one; checked before revocation |
| revoked by this CA, or on a list given | `ErrRevoked`, naming which one |
| a list given is past its next update | `ErrStaleCRL` |
| the chain stops short of the root (a `.crt` holding the certificate alone) | `ErrIncompleteChain`, naming the certificate and its missing issuer: give the chain, or `ca.Intermediates(...)` |
| from another root | Go's `x509.UnknownAuthorityError` |
| not for a use given with `Usage` | Go's `x509.CertificateInvalidError`, `Reason` `x509.IncompatibleUsage` (`errors.As`). A CA that lists uses limits what is under it, and a certificate that lists none may be used for anything - Go's TLS rule |
| not for a host given with `Host` | Go's `x509.HostnameError` (`errors.As`). DNS names (wildcards are one label) and IP addresses; never the common name, as Go's TLS. Every host given must match |

Checks stop at the first problem, in that order: the chain, the dates, the revocations, the uses, the hosts.

Taking the holder's chain is safe: every certificate in it must be signed by the next, up to the root, so a forged or swapped intermediate is refused. `Check(leaf, chain...)` stays for TLS, where a peer's certificates are a `[]*x509.Certificate`.

## On the receiving side

A server taking client certificates, or a client checking a server, has the root and the CRLs the CAs publish - not the CAs. It checks with those:

```go
l, err := ca.ParseCRL(pemCRL)            // PEM (crl.pem) or DER, as fetched
err = ca.CheckCert(cert, roots, ca.Intermediates(chain...), ca.CRL(rootList, issuingList))
// ca.ErrRevoked, ca.ErrExpired, ca.ErrStaleCRL (a list past its next update: fetch the newer one)
```

In TLS, `Revocations` makes the same check during the handshake, for either side:

```go
var revs ca.Revocations
cfg := cert.MutualTLS()
cfg.VerifyConnection = revs.VerifyConnection
revs.Set(rootList, issuingList)          // again whenever newer lists are published
```

| | |
| --- | --- |
| a CRL lists the certificate, or a CA above it | refused, `ErrRevoked`: revoking an intermediate refuses everything under it |
| a list is past its next update | refused, `ErrStaleCRL`, until a newer one is set |
| no list for an issuer | that issuer is not checked for revocation |
| a resumed TLS session | checked again: `VerifyConnection` runs on resumption, where `VerifyPeerCertificate` does not |
| a certificate TLS did not verify (`InsecureSkipVerify`, `RequireAnyClientCert`) | refused: there is no chain to check |

Every certificate a list covers is refused while the list is out of date, so set newer lists well before `NextUpdate` - a CRL is current for `CRLLife` (7 days) unless made with `Valid`. [wg](../wg)'s `CheckCert` makes the same check for WireGuard peers, from the same code. [wg](../wg)'s `CheckCert` makes the same check with the CRL, from the same code.

## What it does not do

There is no OCSP, no ACME, no PKCS#12 (see [Bundling](#bundling-as-p12--pfx)) and no certificate store or database: a CA is its directory, and the certificates it issued are wherever you saved them. Revocation is by serial number and published as a CRL.

## Example

[examples/ca](../examples/ca) is a command for all of the above (`root`, `intermediate`, `issue`, `request`, `sign`, `revoke`, `check`, `crl`, `show`), plus `demo`, which runs it all in memory, including a mutual TLS call. `bash examples/check-ca.sh` runs the command through a CA's life and has openssl check every file, for every algorithm.

```bash
cd examples
go run ./ca root -dir pki/root -permit dmarts.app
go run ./ca intermediate -ca pki/root -dir pki/issuing
go run ./ca issue -ca pki/issuing -out pki/certs api.dmarts.app 10.0.0.5
go run ./ca demo
```
