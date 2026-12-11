#!/bin/bash
# check-linux.sh builds the examples and runs every command of the iface, addr,
# route, neigh, ipvs and netlink examples in a network namespace of its own,
# checking each result. Linux only.
#
#	bash examples/check-linux.sh     # as root through sudo: everything
#	NOSUDO=1 unshare -r -n bash examples/check-linux.sh   # as any user: all but IPVS
set -u
if [ -z "${IN_NS:-}" ]; then
	# Build as this user, then run the commands in a network namespace of
	# their own - as root through sudo, or (NOSUDO=1) in the namespace the
	# caller made.
	here=$(cd "$(dirname "$0")" && pwd)
	bin=$(mktemp -d)
	trap 'rm -rf "$bin"' EXIT
	(cd "$here" && GOWORK=off go build -o "$bin/" ./iface ./addr ./route ./neigh ./ipvs ./netlink) || exit 1
	if [ -n "${NOSUDO:-}" ]; then
		IN_NS=1 bash "$0" "$bin"
	else
		sudo -n env IN_NS=1 unshare -n bash "$0" "$bin"
	fi
	exit $?
fi
cd "$1" || exit 1
pass=0 fail=0
run() {
	local want=0
	[ "$1" = "!" ] && { want=1; shift; }
	out=$("$@" 2>&1); rc=$?
	if { [ $want = 0 ] && [ $rc = 0 ]; } || { [ $want = 1 ] && [ $rc != 0 ]; }; then pass=$((pass + 1)); s=ok; else fail=$((fail + 1)); s=FAIL; fi
	echo "[$s] $*"
	[ -n "$out" ] && echo "$out" | head -6 | sed 's/^/      /'
}
has() {
	local want=$1; shift
	out=$("$@" 2>&1)
	if echo "$out" | grep -q -- "$want"; then pass=$((pass + 1)); echo "[ok] $* has '$want'"; else fail=$((fail + 1)); echo "[FAIL] $* lacks '$want'"; echo "$out" | head -8 | sed 's/^/      /'; fi
}
lacks() {
	local want=$1; shift
	out=$("$@" 2>&1)
	if echo "$out" | grep -q -- "$want"; then fail=$((fail + 1)); echo "[FAIL] $* still has '$want'"; else pass=$((pass + 1)); echo "[ok] $* lacks '$want'"; fi
}
V6=0
[ -d /proc/sys/net/ipv6 ] && V6=1

echo "== iface: create every kind, change, list"
run ./iface up lo
run ./iface add-dummy vip0 noarp
run ./iface add-dummy lab0
run ./iface add-veth va vb
run ./iface add-ipip-external tunl1
run ./iface add-ipip tun0 198.51.100.1 198.51.100.2 64
run ! ./iface add-ipip tun6 198.51.100.1 2001:db8::2
run ! ./iface add-dummy vip0
run ./iface mtu va 1400
run ! ./iface mtu va 1
run ./iface mac va 52:54:00:12:34:56
run ./iface down vb
has "vb	veth" ./iface list
has "tunl1	ipip" ./iface list
has "mtu 1400	52:54:00:12:34:56" ./iface list
run ./iface up vb
run ./netlink links
run ./netlink family nlctrl

echo "== addr: add, lease, many leases, remove"
run ./addr add lab0 198.18.0.1/24
[ $V6 = 1 ] && run ./addr add lab0 2001:db8:5::1/64
run ./addr add vip0 192.0.2.10/32
run ! ./addr add vip0 192.0.2.10/32
run ./addr put vip0 192.0.2.11/32 2s
run ./addr put-all vip0 30s 192.0.2.12/32 192.0.2.13/32 192.0.2.14/32
has "192.0.2.11/32" ./addr list
has "192.0.2.14/32" ./addr list
run ./iface source lab0 198.18.0.99
run ./iface find lab0
sleep 3
lacks "192.0.2.11/32" ./addr list # the 2 s lease lapsed
run ./addr delete vip0 192.0.2.10/32
run ! ./addr delete vip0 192.0.2.10/32
has "192.0.2.30/32 lapsed" ./iface plumb vip0 192.0.2.30/32 2s 3s # a lease renewed for 3 s, then gone by itself
lacks "192.0.2.30/32" ./addr list

echo "== route: add every kind, match, gateway, replace, remove"
run ./route add 10.99.0.0/16 via 198.18.0.254 dev lab0 metric 50
run ./route add 0.0.0.0/0 via 198.18.0.254 dev lab0
run ./route add 10.66.0.0/16 reject
run ./route add 10.97.0.0/16 dev lab0
[ $V6 = 1 ] && run ./route add 2001:db8:99::/48 via 2001:db8:5::fe dev lab0 metric 7
run ! ./route add 10.99.0.0/16 via 198.18.0.254 dev lab0 metric 50
has "10.99.0.0/16 via 198.18.0.254 dev lab0 metric 50" ./route table
has "10.66.0.0/16 reject" ./route table
[ $V6 = 1 ] && has "2001:db8:99::/48 via 2001:db8:5::fe dev lab0 metric 7" ./route table
has "10.99.0.0/16 via 198.18.0.254" ./route match 10.99.3.4
has "0.0.0.0/0 via 198.18.0.254" ./route match 8.8.8.8 lab0
has "198.18.0.254" ./route gateway lab0
has "dev lab0 src 198.18.0.1" ./route via 8.8.8.8
run ./route replace 10.99.0.0/16 via 198.18.0.253 dev lab0 metric 50
has "10.99.0.0/16 via 198.18.0.253" ./route table
run ./route delete 10.99.0.0/16 via 198.18.0.253 dev lab0 metric 50
run ! ./route delete 10.99.0.0/16 via 198.18.0.253 dev lab0 metric 50
run ./route delete 10.66.0.0/16 reject

echo "== neigh: pin, look up, unpin; announce, probe and resolve over the veth"
run ./neigh pin lab0 198.18.0.21 52:54:00:00:00:21
has "198.18.0.21 dev lab0 lladdr 52:54:00:00:00:21 PERMANENT" ./neigh lookup lab0 198.18.0.21
has "198.18.0.21 dev lab0" ./neigh table
run ./neigh unpin lab0 198.18.0.21
run ! ./neigh unpin lab0 198.18.0.21
run ! ./neigh lookup lab0 198.18.0.21
run ./addr add va 198.18.9.1/24
run ./addr add vb 198.18.9.2/24
run ./neigh announce va 198.18.9.1
has "198.18.9.77	free" ./neigh probe va 198.18.9.77
run ! ./neigh resolve 198.18.9.77

echo "== ipvs: as root itself, with ip_vs loaded"
if ./ipvs flush >/dev/null 2>&1; then
	run ./ipvs add-service tcp 198.18.0.20 80 wrr
	run ! ./ipvs add-service tcp 198.18.0.20 80 wrr
	run ./ipvs add-dest tcp 198.18.0.20 80 198.18.0.21 80 3 route
	run ./ipvs add-dest tcp 198.18.0.20 80 198.18.0.22 80 1 tunnel
	run ./ipvs add-dest tcp 198.18.0.20 80 198.18.0.23 8080 1 masquerade
	run ./ipvs update-dest tcp 198.18.0.20 80 198.18.0.21 80 0 route
	run ./ipvs update-service tcp 198.18.0.20 80 rr 300s
	has "tcp/198.18.0.20:80 rr persistent 5m0s" ./ipvs list
	has "198.18.0.21:80 route weight 0" ./ipvs list
	has "198.18.0.22:80 tunnel weight 1" ./ipvs list
	has "198.18.0.23:8080 masquerade weight 1" ./ipvs list
	if [ $V6 = 1 ]; then
		run ./ipvs add-service udp 2001:db8:5::20 53 sh
		run ./ipvs add-dest udp 2001:db8:5::20 53 2001:db8:5::21 53 1 route
		has "udp/\[2001:db8:5::20\]:53 sh" ./ipvs list
		has "\[2001:db8:5::21\]:53 route weight 1" ./ipvs list
	fi
	run ./ipvs del-dest tcp 198.18.0.20 80 198.18.0.22 80
	run ./ipvs del-dest tcp 198.18.0.20 80 198.18.0.22 80
	lacks "198.18.0.22:80" ./ipvs list
	run ./ipvs start-sync master lab0 42
	run ./ipvs start-sync backup lab0 42
	run ! ./ipvs start-sync master lab0 42
	has "master on lab0, sync ID 42" ./ipvs daemons
	has "backup on lab0, sync ID 42" ./ipvs daemons
	run ./ipvs stop-sync master
	run ./ipvs stop-sync master
	run ./ipvs stop-sync backup
	run ./ipvs del-service tcp 198.18.0.20 80
	lacks "tcp/198.18.0.20:80" ./ipvs list
	run ./ipvs flush
	lacks "/" ./ipvs list
	run ./netlink family IPVS
else
	echo "[skip] ipvs: it needs root itself (not in a user namespace) and the ip_vs module"
fi

echo "== iface: remove"
run ./iface delete tun0
run ./iface delete va
lacks "vb	veth" ./iface list # a veth pair goes together
run ./iface delete vip0
run ! ./iface delete vip0
echo "RESULT pass=$pass fail=$fail ipv6=$V6"
[ $fail = 0 ]
