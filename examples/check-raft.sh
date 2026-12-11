#!/usr/bin/env bash
# check-raft.sh runs the raft example as three member processes on loopback -
# as three machines would - and drives them through their input: a change on
# a follower, the state on every member, a member that leaves, one that keeps
# its state in a directory over a restart. Any user, any system.
set -u
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
bin=$work/raft
(cd "$here" && GOWORK=off go build -o "$bin" ./raft) || exit 1
pids=()
cleanup() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	rm -rf "$work"
}
trap cleanup EXIT

pass=0 fail=0
ok() { pass=$((pass + 1)); echo "[ok] $*"; }
bad() { fail=$((fail + 1)); echo "[FAIL] $*"; }

secret=$("$bin" secret)
[ ${#secret} -eq 43 ] && ok "secret is 43 characters" || bad "secret: $secret"

# member N PORT [ARGS...]: a member reading commands from $work/inN, writing $work/outN.
member() {
	local n=$1 port=$2; shift 2
	mkfifo "$work/in$n"
	"$bin" member -secret "$secret" -listen "127.0.0.1:$port" -id "m$n" "$@" <"$work/in$n" >"$work/out$n" 2>"$work/err$n" &
	pids+=($!)
	eval "exec $((10 + n))>\"\$work/in\$n\"" # held open: the member reads until it is closed
}
say() { echo "$2" >&$((10 + $1)); }
# expect N TEXT: member N writes TEXT within 15 s.
expect() {
	for _ in $(seq 150); do
		grep -q -- "$2" "$work/out$1" && { ok "member $1: $2"; return; }
		sleep 0.1
	done
	bad "member $1 never wrote '$2'"; sed 's/^/      /' "$work/out$1" "$work/err$1"
}

member 1 19701
expect 1 "member m1-"
expect 1 "leader: true"
member 2 19702 -join 127.0.0.1:19701
member 3 19703 -join 127.0.0.1:19702 # through a follower: it finds the leader
expect 2 "member m2-"
expect 3 "member m3-"
say 1 members
expect 1 "127.0.0.1:19703"
say 3 "set color blue"
expect 3 'ok (was "")'
# get reads a member's own copy, which may trail the leader a moment: ask until it is there.
ask() {
	for _ in $(seq 30); do
		say "$1" "$2"
		sleep 0.5
		grep -q -- "$3" "$work/out$1" && { ok "member $1: $2 -> $3"; return; }
	done
	bad "member $1: $2 never gave $3"
}
for n in 1 2 3; do ask $n "get color" '"blue"'; done
say 2 "set nope"
expect 2 "commands:"
say 3 leave
for _ in $(seq 50); do kill -0 "${pids[2]}" 2>/dev/null || break; sleep 0.1; done
kill -0 "${pids[2]}" 2>/dev/null && bad "member 3 did not leave" || ok "member 3 left and stopped"
say 1 members
sleep 1
grep -q "127.0.0.1:19703" <(tail -n 3 "$work/out1") && bad "member 3 still listed" || ok "member 3 is no longer a member"

# A member with a directory is itself again after a restart, with its state.
member 4 19704 -dir "$work/d4"
expect 4 "leader: true"
say 4 "set kept yes"
expect 4 'ok (was "")'
kill "${pids[3]}"; wait "${pids[3]}" 2>/dev/null
exec 14>&-; rm -f "$work/in4"; : >"$work/out4"
member 4 19704 -dir "$work/d4"
expect 4 "member m4"
expect 4 "leader: true"
ask 4 "get kept" '"yes"'

echo "RESULT pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
