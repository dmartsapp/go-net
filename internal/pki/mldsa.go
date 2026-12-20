package pki

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// OpenSSL writes ML-DSA private keys in PKCS#8 as both the 32-byte seed and
// the expanded key (RFC 9881's "both" form); Go reads only the seed. parsePKCS8
// takes the seed from such a key, after checking that the expanded copy is
// the seed's, so a key made by openssl loads as it is.

// The ML-DSA object identifiers (FIPS 204, NIST CSOR) and their (k, l).
var mldsaOIDs = map[string]struct {
	params func() mldsa.Parameters
	k, l   byte
}{
	"2.16.840.1.101.3.4.3.18": {mldsa.MLDSA65, 6, 5},
	"2.16.840.1.101.3.4.3.19": {mldsa.MLDSA87, 8, 7},
}

type pkcs8 struct {
	Version    int
	Algo       pkix.AlgorithmIdentifier
	PrivateKey []byte
}

type mldsaBoth struct {
	Seed     []byte
	Expanded []byte
}

func parsePKCS8(der []byte) (any, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err == nil {
		return k, nil
	}
	var p pkcs8
	if _, e := asn1.Unmarshal(der, &p); e != nil {
		return nil, err
	}
	set, ok := mldsaOIDs[p.Algo.Algorithm.String()]
	if !ok || len(p.PrivateKey) == 0 || p.PrivateKey[0] != 0x30 { // not the "both" form
		return nil, err
	}
	var both mldsaBoth
	if rest, e := asn1.Unmarshal(p.PrivateKey, &both); e != nil || len(rest) > 0 || len(both.Seed) != mldsa.PrivateKeySize {
		return nil, errors.New("x509: malformed ML-DSA private key")
	}
	key, e := mldsa.NewPrivateKey(set.params(), both.Seed)
	if e != nil {
		return nil, fmt.Errorf("x509: %w", e)
	}
	// The expanded key starts rho || K || tr (FIPS 204, skEncode): rho and K
	// come from the seed, tr from the public key.
	h := sha3.SumSHAKE256(append(append([]byte{}, both.Seed...), set.k, set.l), 128)
	want := append(append(append([]byte{}, h[:32]...), h[96:128]...), sha3.SumSHAKE256(key.PublicKey().Bytes(), 64)...)
	if !bytes.HasPrefix(both.Expanded, want) {
		return nil, errors.New("x509: the ML-DSA private key's seed and expanded key differ")
	}
	return key, nil
}
