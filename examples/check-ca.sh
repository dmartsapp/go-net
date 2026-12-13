#!/usr/bin/env bash
# check-ca.sh runs the ca example command through a CA's life - root,
# intermediate, certificates, requests made elsewhere, revocation, CRLs - and
# has openssl check every file it writes, for every key algorithm. Any user,
# any system with bash. OPENSSL picks the openssl (OpenSSL 3 or newer; ML-DSA
# needs 3.5); without one, only the example's own checks run.
set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
bin=$work/ca
(cd "$here" && GOWORK=off go build -o "$bin" ./ca) || exit 1
trap 'rm -rf "$work"' EXIT

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "[ok] $*"; }
bad() { fail=$((fail + 1)); echo "[FAIL] $*"; }
# run WHAT CMD...: CMD succeeds.
run() {
	local what=$1; shift
	if out=$("$@" 2>&1); then ok "$what"; else bad "$what"; echo "$out" | sed 's/^/      /'; fi
}
# refuse WHAT CMD...: CMD fails.
refuse() {
	local what=$1; shift
	if out=$("$@" 2>&1); then bad "$what: it did not fail"; echo "$out" | sed 's/^/      /'; else ok "$what"; fi
}
# has WHAT TEXT CMD...: CMD succeeds and prints TEXT.
has() {
	local what=$1 text=$2; shift 2
	out=$("$@" 2>&1)
	if [ $? -eq 0 ] && grep -q -- "$text" <<<"$out"; then ok "$what"; else bad "$what"; echo "$out" | sed 's/^/      /'; fi
}

ossl=${OPENSSL:-$(command -v openssl || true)}
if [ -n "$ossl" ] && "$ossl" version | grep -q '^OpenSSL [3-9]'; then
	echo "openssl: $("$ossl" version)"
else
	echo "openssl: no OpenSSL 3 or newer - its checks are skipped"
	ossl=
fi
pki=$work/pki

# The example's own flow, default algorithms.
run "root CA" "$bin" root -dir "$pki/root" -name "check root CA" -permit test,10.0.0.0/8,@test
run "intermediate CA" "$bin" intermediate -ca "$pki/root" -dir "$pki/issuing" -name "check issuing CA"
has "an end certificate" "ECDSA P-256" "$bin" issue -ca "$pki/issuing" -out "$pki/certs" api.test 10.0.0.5 ops@test
[ -s "$pki/certs/api.test.crt" ] && [ -s "$pki/certs/api.test.key" ] && ok "api.test.crt and api.test.key" || bad "no api.test files"
case $(ls -l "$pki/certs/api.test.key" "$pki/issuing/ca.key" | cut -c1-10 | sort -u) in
-rw-------) ok "keys are their owner's only" ;;
*) bad "key modes: $(ls -l "$pki/certs/api.test.key" "$pki/issuing/ca.key")" ;;
esac
has "check: good" "good" "$bin" check -ca "$pki/issuing" "$pki/certs/api.test.crt"
refuse "a name the root does not permit" "$bin" issue -ca "$pki/issuing" -out "$pki/certs" api.example.com
refuse "an address the root does not permit" "$bin" issue -ca "$pki/issuing" -out "$pki/certs" x.test 192.168.1.1
has "show: the certificate" "api.test (server, client)" "$bin" show "$pki/certs/api.test.crt"
has "show: the root's constraints" "permits    test 10.0.0.0/8 @test" "$bin" show "$pki/root/ca.crt"

# A key and request made elsewhere, signed; and an offline intermediate.
has "a request" "send the .csr" "$bin" request -out "$pki/req" web.test www.web.test
run "signing it" "$bin" sign -ca "$pki/issuing" -out "$pki/certs" -server "$pki/req/web.test.csr"
[ ! -e "$pki/certs/web.test.key" ] && ok "no key for a signed request" || bad "a key was written for a request"
has "show: server only" "web.test (server)" "$bin" show "$pki/certs/web.test.crt"
run "an intermediate's request" "$bin" request -out "$pki/req" -key P384 "offline issuing CA"
has "signed as a CA" "intermediate CA" "$bin" sign -ca "$pki/root" -out "$pki/certs" -as-ca "$pki/req/offline issuing CA.csr"
refuse "an intermediate cannot make a CA" "$bin" sign -ca "$pki/issuing" -out "$pki/certs" -as-ca "$pki/req/offline issuing CA.csr"

if [ -n "$ossl" ]; then
	sed -n '/^-----BEGIN /,/^-----END /{p;/^-----END /q;}' "$pki/certs/api.test.crt" >"$work/api.pem"
	sed -n '/^-----BEGIN /,/^-----END /{p;/^-----END /q;}' "$pki/issuing/ca.crt" >"$work/issuing.pem"
	v=("$ossl" verify -CAfile "$pki/root/ca.crt" -untrusted "$work/issuing.pem")
	run "openssl: chain, server, api.test" "${v[@]}" -purpose sslserver -verify_hostname api.test "$work/api.pem"
	run "openssl: chain, client, 10.0.0.5" "${v[@]}" -purpose sslclient -verify_ip 10.0.0.5 "$work/api.pem"
	refuse "openssl: not for other.test" "${v[@]}" -verify_hostname other.test "$work/api.pem"
	run "openssl: the signed request" "${v[@]}" -purpose sslserver -verify_hostname www.web.test "$pki/certs/web.test.crt"
	refuse "openssl: a server-only certificate as a client" "${v[@]}" -purpose sslclient "$pki/certs/web.test.crt"
	run "openssl: the offline intermediate" "$ossl" verify -CAfile "$pki/root/ca.crt" "$pki/certs/offline issuing CA.crt"
	for k in "$pki/root/ca.key" "$pki/issuing/ca.key" "$pki/certs/api.test.key" "$pki/req/web.test.key"; do
		run "openssl reads $(basename "$(dirname "$k")")/$(basename "$k")" "$ossl" pkey -in "$k" -noout
	done
	# openssl's own key and request, signed by ours.
	"$ossl" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/o.key" 2>/dev/null
	"$ossl" req -new -key "$work/o.key" -subj /CN=o.test -addext subjectAltName=DNS:o.test -out "$work/o.csr" 2>/dev/null
	run "signing openssl's request" "$bin" sign -ca "$pki/issuing" -out "$work" "$work/o.csr"
	run "openssl: its certificate" "${v[@]}" -verify_hostname o.test "$work/o.crt"
fi

# Revocation.
has "revoke" "revoked api.test" "$bin" revoke -ca "$pki/issuing" "$pki/certs/api.test.crt"
has "check: revoked" "revoked" bash -c '"$0" check -ca "$1" "$2"; true' "$bin" "$pki/issuing" "$pki/certs/api.test.crt"
refuse "check fails on it" "$bin" check -ca "$pki/issuing" "$pki/certs/api.test.crt"
has "check: the others still good" "good" "$bin" check -ca "$pki/issuing" "$pki/certs/web.test.crt"
refuse "revoke: not this CA's" "$bin" revoke -ca "$pki/root" "$pki/certs/api.test.crt"
has "crl" "BEGIN X509 CRL" "$bin" crl -ca "$pki/issuing" -valid 48h
has "show: CRL 2, 1 revoked" "CRL 2 .* 1 revoked" "$bin" show "$pki/issuing/crl.pem"
if [ -n "$ossl" ]; then
	has "openssl: the CRL's signature" "verify OK" "$ossl" crl -in "$pki/issuing/crl.pem" -CAfile "$work/issuing.pem" -noout
	refuse "openssl: refuses the revoked certificate" "${v[@]}" -crl_check -CRLfile "$pki/issuing/crl.pem" "$work/api.pem"
	run "openssl: takes the others" "${v[@]}" -crl_check -CRLfile "$pki/issuing/crl.pem" "$pki/certs/web.test.crt"
fi

# Every algorithm: a chain of root, intermediate and end certificate.
algs=$([ -n "$ossl" ] && "$ossl" list -signature-algorithms 2>/dev/null)
for a in P256 P384 P521 Ed25519 MLDSA65 MLDSA87 RSA4096; do
	d=$work/$a
	"$bin" root -dir "$d/root" -key "$a" >/dev/null &&
		"$bin" intermediate -ca "$d/root" -dir "$d/issuing" -key "$a" >/dev/null &&
		"$bin" issue -ca "$d/issuing" -out "$d" -key "$a" "$a.test" >/dev/null &&
		"$bin" check -ca "$d/issuing" "$d/$a.test.crt" >/dev/null &&
		ok "$a: root, intermediate, certificate" || { bad "$a: the chain"; continue; }
	[ -n "$ossl" ] || continue
	case $a in MLDSA*) grep -q "ML-DSA-${a#MLDSA}" <<<"$algs" || { echo "[skip] $a: this openssl has no ML-DSA"; continue; } ;; esac
	sed -n '/^-----BEGIN /,/^-----END /{p;/^-----END /q;}' "$d/issuing/ca.crt" >"$d/issuing.pem"
	run "$a: openssl verifies it" "$ossl" verify -CAfile "$d/root/ca.crt" -untrusted "$d/issuing.pem" -verify_hostname "$a.test" "$d/$a.test.crt"
done

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
