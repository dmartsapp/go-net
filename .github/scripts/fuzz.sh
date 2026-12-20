#!/usr/bin/env bash
# Run every fuzz test (func FuzzXxx in a _test.go file) of the modules given on
# generated input for a while:
#
#   bash .github/scripts/fuzz.sh [time per test, default 30s] [module dirs, default: all with fuzz tests]
#
# `go test` - and so make check and CI's tests - runs each fuzz test over its
# seeds only, like any other test; this goes on to inputs the seeds did not
# think of. go test -fuzz takes one test of one package at a time, so they run
# one after another, each in its own module (GOWORK=off, as the Makefile). An
# input that breaks one is written to the package's testdata/fuzz/<FuzzName>/:
# commit it with the fix, and it is a seed from then on. Exit status 1 if any
# failed (each is named at the end).
set -euo pipefail
export GOWORK=off
fuzztime="${1:-30s}"
shift || true
modules=("$@")
if [ "${#modules[@]}" -eq 0 ]; then
  mapfile -t modules < <(grep -l '^func Fuzz' --include='*_test.go' -r . | xargs -n1 dirname | sort -u)
fi
failed=""
ran=0
for m in "${modules[@]}"; do
  [ -f "$m/go.mod" ] || [ -n "$(ls "$m"/*_test.go 2>/dev/null)" ] || continue
  while read -r dir pkg; do
    names="$(sed -n 's/^func \(Fuzz[A-Za-z0-9_]*\)(.*/\1/p' "$dir"/*_test.go 2>/dev/null | sort -u || true)"
    for name in $names; do
      echo "==> $pkg $name ($fuzztime)"
      ran=$((ran + 1))
      if ! (cd "$dir" && go test . -run '^$' -fuzz "^${name}\$" -fuzztime "$fuzztime"); then
        failed="$failed  $pkg $name"$'\n'
      fi
    done
  done < <(cd "$m" && go list -f '{{.Dir}} {{.ImportPath}}' ./...)
done
if [ "$ran" -eq 0 ]; then
  echo "fuzz: no fuzz tests in ${modules[*]}" >&2
  exit 1
fi
if [ -n "$failed" ]; then
  printf 'fuzz: FAILED - the inputs are in testdata/fuzz/ of each package:\n%s' "$failed" >&2
  exit 1
fi
echo "fuzz: $ran fuzz tests, $fuzztime each, no failure"
