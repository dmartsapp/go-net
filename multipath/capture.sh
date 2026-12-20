#!/bin/sh
# capture.sh - a copy of what go-net's multipath reads from a Linux machine's
# /sys, as text, for reading elsewhere (multipath.Root) and for tests. Run it
# on the machine, as any user; it only reads:
#
#	sh capture.sh > san-host.txt
#
# The copy holds the machine's WWNs, IQNs, NQNs, device serial numbers and
# network addresses: look through it before you send it anyone. Each line is
# one of (the format multipath's tests read; links are written from the root):
#
#	f path value     a file ("\n" for a newline)
#	x path hex       a binary file (VPD pages)
#	l path target    a link
#	d path           a directory
#
# To turn the copy back into a tree, see sysfs() in manifest_test.go.

set -u
SYS=${SYS:-/sys}
SYSR=$(cd "$SYS" && pwd -P) || exit 1

rel() { # a real path, from the root
	printf '%s' "${1#"$SYSR"/}"
}

f() { # f path: a text attribute, if it is there and readable
	[ -f "$SYS/$1" ] && [ -r "$SYS/$1" ] || return 0
	v=$(head -c 4096 "$SYS/$1" 2>/dev/null | tr -d '\000' | awk 'NR > 1 { printf "\\n" } { printf "%s", $0 }') || return 0
	printf 'f %s %s\n' "$1" "$v"
}

x() { # x path: a binary attribute
	[ -f "$SYS/$1" ] && [ -r "$SYS/$1" ] || return 0
	v=$(od -An -v -tx1 "$SYS/$1" 2>/dev/null | tr -d ' \n') || return 0
	[ -n "$v" ] && printf 'x %s %s\n' "$1" "$v"
}

l() { # l path: a link, and where it leads
	[ -L "$SYS/$1" ] || return 0
	t=$(readlink -f "$SYS/$1") || return 0
	printf 'l %s %s\n' "$1" "$(rel "$t")"
}

d() { # d path: a directory
	[ -d "$SYS/$1" ] && printf 'd %s\n' "$1"
}

real() { # real path: where a link leads, from the root
	rel "$(readlink -f "$SYS/$1")"
}

entries() { # entries dir: the names in a directory
	[ -d "$SYS/$1" ] || return 0
	ls -1 "$SYS/$1" 2>/dev/null
}

echo "# capture.sh, $(uname -r), $(date -u +%Y-%m-%dT%H:%M:%SZ)"

for h in $(entries class/fc_host); do
	l "class/fc_host/$h"
	r=$(real "class/fc_host/$h")
	l "$r/device"
	for a in port_name node_name port_state speed fabric_name; do f "$r/$a"; done
	for a in $(entries "$r/statistics"); do f "$r/statistics/$a"; done
done
for p in $(entries class/fc_remote_ports); do
	l "class/fc_remote_ports/$p"
	r=$(real "class/fc_remote_ports/$p")
	for a in port_name node_name port_id roles port_state; do f "$r/$a"; done
done

for h in $(entries class/iscsi_host); do
	l "class/iscsi_host/$h"
	r=$(real "class/iscsi_host/$h")
	for a in initiatorname ipaddress netdev; do f "$r/$a"; done
done
for s in $(entries class/iscsi_session); do
	l "class/iscsi_session/$s"
	r=$(real "class/iscsi_session/$s")
	l "$r/device"
	for a in targetname state; do f "$r/$a"; done
done
for c in $(entries class/iscsi_connection); do
	l "class/iscsi_connection/$c"
	r=$(real "class/iscsi_connection/$c")
	for a in persistent_address persistent_port address port; do f "$r/$a"; done
done

for h in $(entries class/sas_host); do
	l "class/sas_host/$h"
	l "$(real "class/sas_host/$h")/device"
done
for p in $(entries class/sas_phy); do
	l "class/sas_phy/$p"
	f "$(real "class/sas_phy/$p")/sas_address"
done
for e in $(entries class/sas_device); do
	l "class/sas_device/$e"
	f "$(real "class/sas_device/$e")/sas_address"
done

for s in $(entries class/scsi_device); do
	l "class/scsi_device/$s"
	r=$(real "class/scsi_device/$s")
	l "$r/device"
	dev=$(real "class/scsi_device/$s/device")
	for a in type state wwid access_state preferred_path ioerr_cnt iotmo_cnt vendor model rev; do f "$dev/$a"; done
	for a in vpd_pg80 vpd_pg83; do x "$dev/$a"; done
	for b in $(entries "$dev/block"); do
		d "$dev/block/$b"
		f "$dev/block/$b/size"
		for h in $(entries "$dev/block/$b/holders"); do
			l "$dev/block/$b/holders/$h"
			hr=$(real "$dev/block/$b/holders/$h")
			f "$hr/dm/uuid"
			f "$hr/dm/name"
		done
	done
	for k in scsi_tape scsi_changer scsi_generic; do
		for e in $(entries "$dev/$k"); do d "$dev/$k/$e"; done
	done
done

for c in $(entries class/nvme); do
	l "class/nvme/$c"
	r=$(real "class/nvme/$c")
	for a in transport state address subsysnqn hostnqn model serial firmware_rev; do f "$r/$a"; done
	for n in $(entries "$r"); do
		case $n in
		nvme*n*) ;;
		*) continue ;;
		esac
		d "$r/$n"
		for a in wwid nsid ana_state size; do f "$r/$n/$a"; done
		head=$(printf '%s' "$n" | sed 's/c[0-9]*n/n/')
		if [ "$head" != "$n" ]; then
			l "block/$head"
			hr=$(real "block/$head")
			for a in wwid nsid; do f "$hr/$a"; done
		fi
	done
done

for i in $(entries class/net); do
	[ -L "$SYS/class/net/$i/device" ] || continue
	l "class/net/$i"
	l "$(real "class/net/$i")/device"
done
if command -v ip >/dev/null 2>&1; then
	a=$(ip -br addr 2>/dev/null | awk 'NR > 1 { printf "\\n" } { $2 = ""; printf "%s", $0 }')
	[ -n "$a" ] && printf 'f go-net-capture/ifaddrs %s\n' "$a"
fi
