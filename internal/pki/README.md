# internal/pki

What go-net's [ca](../../ca) and [wg](../../wg) share: the keys they accept, PEM, and the check a certificate's receiver makes - its chain, its validity and its issuers' published revocation lists ([#5](https://github.com/dmartsapp/go-net/issues/5)). With one base, a certificate is valid by one definition on both sides: `ca` checks what it issues with the code `wg` checks what it receives with.

It is internal: Go lets only go-net's own modules import it, and its API may change in any version. It is tagged (`internal/pki/vX.Y.Z`) only because `ca` and `wg` require it. Use `ca` and `wg`; they keep their own names over it, and return its errors wrapped, so `errors.Is` matches `ErrRevoked`, `ErrExpired` and `ErrStaleCRL` from either.

It needs nothing outside the standard library.

| | |
|---|---|
| `Algorithm`, `AlgorithmOf`, `ParseAlgorithm`, `NewKey`, `ErrWeakKey` | the keys accepted: ECDSA P-256/P-384/P-521, Ed25519, ML-DSA-65/87, RSA 3072+; and X25519, for key agreement only |
| `KeyPEM`, `ParseKey`, `CertPEM`, `ParseCerts`, `ParseCRL` | PEM, as openssl writes it |
| `Check`, `Trust` | the receiver's check: the chain to a root, the dates of every certificate on it, and the CRLs (`ErrRevoked`, `ErrExpired`, `ErrStaleCRL`) |
| `AgreementKey` | the X25519 key in a certificate, which Go's `ParseCertificate` leaves out |
| `CreateCertificate` | `x509.CreateCertificate`, and for an X25519 key too: made with a stand-in key, the X25519 key put in its place, signed again |
