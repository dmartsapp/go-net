#!/bin/bash
# check-wg.sh builds the wg example and runs a WireGuard tunnel between two
# sites on different networks, joined by a routed "internet" between them, each
# site a network namespace of its own. Linux, as root through sudo; it needs
# iproute2 (ip) for the lab and ping. Nothing outside the namespaces is touched,
# and they go when the script ends.
#
#	bash examples/check-wg.sh
#
#	site A  eth0 198.51.100.1  --  internet (routes)  --  203.0.113.1 eth0  site B
#	        wg0  10.9.0.1/24   ========= tunnel ========  10.9.0.2/24 wg0
#	                                                      192.168.20.1/24 lan0
set -u
if [ -z "${IN_NS:-}" ]; then
	here=$(cd "$(dirname "$0")" && pwd)
	bin=$(mktemp -d)
	trap 'rm -rf "$bin"' EXIT
	(cd "$here" && GOWORK=off go build -o "$bin/" ./wg) || exit 1
	# A network namespace (the internet) and a mount namespace of its own,
	# so the sites' ip netns names vanish with it.
	sudo -n env IN_NS=1 unshare -n -m --propagation private bash "$0" "$bin"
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
	[ -n "$out" ] && echo "$out" | head -12 | sed 's/^/      /'
}
has() {
	local want=$1; shift
	out=$("$@" 2>&1)
	if echo "$out" | grep -q -- "$want"; then pass=$((pass + 1)); echo "[ok] $* has '$want'"; else fail=$((fail + 1)); echo "[FAIL] $* lacks '$want'"; echo "$out" | head -12 | sed 's/^/      /'; fi
}
lacks() {
	local want=$1; shift
	out=$("$@" 2>&1)
	if echo "$out" | grep -q -- "$want"; then fail=$((fail + 1)); echo "[FAIL] $* has '$want'"; else pass=$((pass + 1)); echo "[ok] $* lacks '$want'"; fi
}
A() { ip netns exec site-a "$@"; }
B() { ip netns exec site-b "$@"; }

# The lab: the internet routes between the sites' public networks.
mkdir -p /run/netns && mount -t tmpfs none /run/netns
ip netns add site-a && ip netns add site-b
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
ip link add ia type veth peer name eth0 netns site-a
ip link add ib type veth peer name eth0 netns site-b
ip addr add 198.51.100.254/24 dev ia && ip link set ia up
ip addr add 203.0.113.254/24 dev ib && ip link set ib up
for s in A B; do $s ip link set lo up; $s ip link set eth0 up; done
A ip addr add 198.51.100.1/24 dev eth0 && A ip route add default via 198.51.100.254
B ip addr add 203.0.113.1/24 dev eth0 && B ip route add default via 203.0.113.254
B ip link add lan0 type dummy && B ip addr add 192.168.20.1/24 dev lan0 && B ip link set lan0 up
run A ping -c1 -W2 203.0.113.1

# Keys: each site its own.
./wg key > a.key && ./wg key > b.key && ./wg psk > ab.psk
apub=$(./wg pub a.key) bpub=$(./wg pub b.key)
has "$apub" bash -c "./wg pub - < a.key"
run ! ./wg pub ab.psk.missing

# B listens; A reaches out to B's public address.
run B ./wg up wg0 b.key listen=51820 address=10.9.0.2/24
run A ./wg up wg0 a.key address=10.9.0.1/24 mtu=1400
run B ./wg peer wg0 "$apub" allow=10.9.0.1/32 psk=ab.psk
run A ./wg peer wg0 "$bpub" endpoint=203.0.113.1:51820 allow=10.9.0.2/32,192.168.20.0/24 psk=ab.psk
has "listening port: 51820" B ./wg show wg0
has "mtu 1400" A ip link show wg0
has "192.168.20.0/24 dev wg0" A ip route
has "persistent keepalive: every 25s" A ./wg show wg0

# Through the tunnel: B's tunnel address, and B's network behind it.
run A ping -c2 -W2 10.9.0.2
run A ping -c2 -W2 192.168.20.1
run B ping -c2 -W2 10.9.0.1
has "latest handshake" A ./wg show wg0
has "endpoint: 198.51.100.1:" B ./wg show wg0
has "transfer:" B ./wg show wg0
has "preshared key" A ./wg show wg0

# Not allowed: B's own network, as a source, is not A's to send from.
run ! A ping -c1 -W1 -I 198.51.100.1 192.168.20.1

# Changing the peer: B's network no longer allowed, its route goes.
run A ./wg peer wg0 "$bpub" allow=10.9.0.2/32 keepalive=0
lacks "192.168.20.0/24" A ip route
lacks "persistent keepalive" A ./wg show wg0
run ! A ping -c1 -W1 192.168.20.1
run A ping -c1 -W2 10.9.0.2
# A network routed elsewhere is refused; noroutes leaves routing alone.
run ! A ./wg peer wg0 "$bpub" allow=10.9.0.2/32,198.51.100.0/24
run A ./wg peer wg0 "$bpub" allow=10.9.0.2/32,172.16.0.0/16 noroutes
lacks "172.16.0.0/16" A ip route

# Mistakes.
run ! A ./wg up wg0 a.key
run ! A ./wg peer wg0 notakey
run ! A ./wg peer wg0 "$bpub" endpoint=nowhere.invalid:51820
run ! A ./wg show nosuch

# Removing: the peer, then the devices.
run A ./wg remove wg0 "$bpub"
lacks "peer:" A ./wg show wg0
run ! A ping -c1 -W1 10.9.0.2
run A ./wg remove wg0 "$bpub"
run A ./wg down wg0
run B ./wg down wg0
run ! A ip link show wg0

echo "RESULT pass=$pass fail=$fail"
[ $fail = 0 ]
