#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The router installer, run on OpenWrt itself: an image of a release,
# booted in QEMU, with a device on its LAN and the tunnel's server on its
# WAN, each in a network of its own. Root is needed, for the networks.
#
#   sudo scripts/openwrt-e2e.sh 25.12.6            # x86-64
#   sudo scripts/openwrt-e2e.sh 24.10.8 malta-be   # MIPS, big-endian
#
# Most routers OpenWrt runs on have a big-endian MIPS processor, as the
# Malta board in QEMU has; there the program is run under emulation of
# the whole machine, which is slow, and everything waits longer.
#
# The WAN side refuses whatever comes from the router itself, as a
# censored network would: what reaches the destination there came through
# the tunnel. It checks that the installer fetches and checks a release,
# gets the kernel's TUN driver from OpenWrt's packages (the router reaches
# the internet through the WAN side for that), that the LAN device and the
# router reach the destination by address and by name, that the end of a
# request goes through, that the service comes back after a reboot, that
# the program can be kept compressed, that removing it leaves the router as
# it was, and that a router with no driver and no internet takes one from
# a file.
set -euo pipefail

VERSION=${1:?which OpenWrt release, as 25.12.6}
TARGET=${2:-x86-64}
case "$TARGET" in
	x86-64) ARCH=amd64 SLOW=1 ;;
	malta-be) ARCH=mips SLOW=4 ;;
	*)
		echo "no such router here: $TARGET (x86-64 or malta-be)" >&2
		exit 2
		;;
esac
HERE=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d /tmp/openwrt-e2e.XXXXXX)
ZONE=t.example
# The destination. Its address is not one of those OpenWrt's resolver
# refuses in answers (private, shared, documentation: rebind protection),
# and its name is not under one it keeps to itself (.test, .local, .lan).
ORIGIN=198.19.80.80
NAME=origin.novra.example
pids=()

say() { echo "== $*"; }
fail() {
	echo "FAILED: $*" >&2
	exit 1
}

finish() {
	status=$?
	if [ "$status" != 0 ]; then
		echo "--- the router's console, last lines ---"
		tail -n 60 "$WORK/serial.log" 2> /dev/null || true
		echo "--- the router's log ---"
		r "logread | tail -n 80" 2> /dev/null || true
		echo "--- the tunnel's server ---"
		tail -n 30 "$WORK/server.log" 2> /dev/null || true
	fi
	for pid in "${pids[@]}"; do kill "$pid" 2> /dev/null || true; done
	sleep 1
	ip netns del client 2> /dev/null || true
	ip netns del inet 2> /dev/null || true
	for dev in brl brw tap-lan tap-wan vl0 vw0 vu0; do ip link del "$dev" 2> /dev/null || true; done
	iptables -t nat -D POSTROUTING -s 10.98.0.0/30 ! -d 10.98.0.0/30 -j MASQUERADE 2> /dev/null || true
	iptables -t nat -D POSTROUTING -s 10.99.0.0/24 ! -d 10.99.0.0/24 -j MASQUERADE 2> /dev/null || true
	iptables -D FORWARD -i vu0 -j ACCEPT 2> /dev/null || true
	iptables -D FORWARD -o vu0 -j ACCEPT 2> /dev/null || true
	exit "$status"
}
trap finish EXIT

# r runs a command on the router, over SSH from the LAN device; fresh
# OpenWrt lets root in without a password.
r() {
	ip netns exec client ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
		-o ConnectTimeout=5 -o BatchMode=yes root@192.168.1.1 "$@"
}
# lan runs a command on the LAN device.
lan() { ip netns exec client "$@"; }

say "the programs"
cd "$HERE"
# Static, as a release is: OpenWrt's C library is not this machine's.
# MIPS without a floating-point unit, as the release's.
CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH GOMIPS=softfloat go build -trimpath -ldflags '-s -w' -o "$WORK/novra" ./cmd/novra
go build -o "$WORK/tunnelserver" ./internal/e2e/tunnelserver
file "$WORK/novra" 2> /dev/null || true

say "OpenWrt $VERSION, $TARGET"
# OpenWrt's server is sometimes busy (503) for a while.
fetch() {
	curl -fsSL --retry 8 --retry-delay 15 -o "$WORK/$1" "$base/$1"
	(cd "$WORK" && grep " \*$1\$" sha256sums | sha256sum -c -)
}
case "$TARGET" in
	x86-64)
		base=https://downloads.openwrt.org/releases/$VERSION/targets/x86/64
		curl -fsSL --retry 8 --retry-delay 15 -o "$WORK/sha256sums" "$base/sha256sums"
		image=openwrt-$VERSION-x86-64-generic-squashfs-combined.img.gz
		fetch "$image"
		# The image has padding after its end, which gunzip says
		# (status 2).
		gunzip -c "$WORK/$image" > "$WORK/openwrt.img" || [ $? = 2 ]
		;;
	malta-be)
		base=https://downloads.openwrt.org/releases/$VERSION/targets/malta/be
		curl -fsSL --retry 8 --retry-delay 15 -o "$WORK/sha256sums" "$base/sha256sums"
		kernel=openwrt-$VERSION-malta-be-vmlinux.elf
		image=openwrt-$VERSION-malta-be-rootfs-squashfs.img.gz
		fetch "$kernel"
		fetch "$image"
		gunzip -c "$WORK/$image" > "$WORK/openwrt.img" || [ $? = 2 ]
		# Room after the root file system, which OpenWrt makes the
		# writable overlay of, as on a router's flash.
		truncate -s 160M "$WORK/openwrt.img"
		;;
esac

say "the networks: a LAN with a device, and a WAN with the tunnel's server"
ip netns add client
ip netns add inet
for side in l w; do
	ip link add "br$side" type bridge
	ip link set "br$side" up
done
ip tuntap add tap-lan mode tap
ip tuntap add tap-wan mode tap
ip link set tap-lan master brl up
ip link set tap-wan master brw up
ip link add vl0 type veth peer name vl1
ip link add vw0 type veth peer name vw1
ip link set vl0 master brl up
ip link set vw0 master brw up
ip link set vl1 netns client
ip link set vw1 netns inet
lan ip link set lo up
lan ip link set vl1 up
lan ip addr add 192.168.1.100/24 dev vl1
lan ip route add default via 192.168.1.1
ip netns exec inet ip link set lo up
ip netns exec inet ip link set vw1 up
ip netns exec inet ip addr add 10.99.0.1/24 dev vw1
ip netns exec inet ip addr add "$ORIGIN/32" dev lo
# What the router sends to the destination itself is dropped: only what
# came through the tunnel, from the server here, reaches it.
ip netns exec inet iptables -A INPUT -s 10.99.0.2 -d "$ORIGIN" -j DROP
# The internet, through this machine, for OpenWrt's packages; taken away
# later, for a router that cannot reach them.
ip link add vu0 type veth peer name vu1
ip link set vu1 netns inet
ip addr add 10.98.0.1/30 dev vu0
ip link set vu0 up
ip route add 10.99.0.0/24 via 10.98.0.2
ip netns exec inet ip addr add 10.98.0.2/30 dev vu1
ip netns exec inet ip link set vu1 up
ip netns exec inet ip route add default via 10.98.0.1
ip netns exec inet sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv4.ip_forward=1
# Only what leaves for the internet: where bridged frames pass through
# this machine's firewall (br_netfilter), those between the router and
# the WAN side would be rewritten too.
iptables -t nat -A POSTROUTING -s 10.98.0.0/30 ! -d 10.98.0.0/30 -j MASQUERADE
iptables -t nat -A POSTROUTING -s 10.99.0.0/24 ! -d 10.99.0.0/24 -j MASQUERADE
iptables -I FORWARD -i vu0 -j ACCEPT
iptables -I FORWARD -o vu0 -j ACCEPT

say "the WAN side: the tunnel's server, the destination, a resolver, a release"
"$WORK/tunnelserver" -key "$WORK/key" -keygen
link=$("$WORK/tunnelserver" -key "$WORK/key" -zone "$ZONE" -link 10.99.0.1:53)
ip netns exec inet "$WORK/tunnelserver" -key "$WORK/key" -zone "$ZONE" -listen 10.99.0.1:53 > "$WORK/server.log" 2>&1 &
pids+=($!)
mkdir "$WORK/www" "$WORK/release"
echo "novra-openwrt-page" > "$WORK/www/index.html"
(cd "$WORK/www" && exec ip netns exec inet python3 -m http.server 8080 --bind "$ORIGIN") > /dev/null 2>&1 &
pids+=($!)
cp "$WORK/novra" "$WORK/release/novra-linux-$ARCH"
cp "$HERE/install-openwrt.sh" "$WORK/release/"
(cd "$WORK/release" && sha256sum "novra-linux-$ARCH" install-openwrt.sh > sha256sums.txt)
(cd "$WORK/release" && exec ip netns exec inet python3 -m http.server 8000 --bind 10.99.0.1) > /dev/null 2>&1 &
pids+=($!)
cat > "$WORK/servers.py" << 'EOF'
# A destination that answers once the request has ended, and a resolver
# over TCP that knows one name.
import socket, struct, sys, threading

def to_the_end(conn):
    data = b""
    while True:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    conn.sendall(b"%d bytes, to the end" % len(data))
    conn.close()

def answer(query):
    ident, qd = query[:2], struct.unpack(">H", query[4:6])[0]
    end = 12
    while query[end] != 0:
        end += query[end] + 1
    question = query[12:end + 5]
    qtype = struct.unpack(">H", query[end + 1:end + 3])[0]
    name = query[12:end + 1].lower()
    known = qtype == 1 and name == wanted
    head = ident + b"\x81\x80" + struct.pack(">HHHH", 1, 1 if known else 0, 0, 0)
    body = question
    if known:
        body += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(sys.argv[1])
    return head + body

def resolver(conn):
    try:
        while True:
            size = conn.recv(2, socket.MSG_WAITALL)
            if len(size) < 2:
                break
            query = conn.recv(struct.unpack(">H", size)[0], socket.MSG_WAITALL)
            reply = answer(query)
            conn.sendall(struct.pack(">H", len(reply)) + reply)
    finally:
        conn.close()

def serve(address, port, handler):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((address, port))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()

wanted = b"".join(bytes([len(p)]) + p for p in sys.argv[2].lower().encode().split(b".")) + b"\x00"
threading.Thread(target=serve, args=(sys.argv[1], 8081, to_the_end), daemon=True).start()
serve("10.99.0.1", 5300, resolver)
EOF
ip netns exec inet python3 "$WORK/servers.py" "$ORIGIN" "$NAME" > "$WORK/servers.log" 2>&1 &
pids+=($!)

say "the router"
taps=(-netdev "tap,id=lan,ifname=tap-lan,script=no,downscript=no" -netdev "tap,id=wan,ifname=tap-wan,script=no,downscript=no")
case "$TARGET" in
	x86-64)
		accel=tcg
		[ -w /dev/kvm ] && accel=kvm
		qemu-system-x86_64 -machine "accel=$accel" -m 256 -smp 2 -display none -monitor none \
			-serial "file:$WORK/serial.log" -drive "file=$WORK/openwrt.img,format=raw,if=virtio" "${taps[@]}" \
			-device virtio-net-pci,netdev=lan,mac=52:54:00:00:01:01 \
			-device virtio-net-pci,netdev=wan,mac=52:54:00:00:01:02 &
		;;
	malta-be)
		# The LAN card first, eth0, and the WAN card second, eth1,
		# as OpenWrt names them on this board; in the board's PCI
		# slots 1 and 2 (0x12, 0x13), whose interrupts are wired.
		qemu-system-mips -machine malta -m 256 -display none -vga none -monitor none -nic none \
			-serial "file:$WORK/serial.log" -kernel "$WORK/$kernel" -append "root=/dev/sda console=ttyS0" \
			-drive "file=$WORK/openwrt.img,format=raw" "${taps[@]}" \
			-device pcnet,netdev=lan,mac=52:54:00:00:01:01,addr=0x12 \
			-device pcnet,netdev=wan,mac=52:54:00:00:01:02,addr=0x13 &
		;;
esac
pids+=($!)
up() {
	for _ in $(seq 1 $((90 * SLOW))); do
		r true 2> /dev/null && return 0
		sleep 2
	done
	fail "the router does not answer on its LAN"
}
up
r "cat /etc/openwrt_release | grep DISTRIB_DESCRIPTION; uname -r"
# The Malta board names no WAN when its second card has not come up by
# the first boot; it is named here.
r "uci set network.wan=interface; uci set network.wan.device=eth1;
	uci set network.wan.proto=static; uci set network.wan.ipaddr=10.99.0.2; uci set network.wan.netmask=255.255.255.0;
	uci set network.wan.gateway=10.99.0.1; uci -q delete network.wan.dns;
	uci add_list network.wan.dns=1.1.1.1; uci add_list network.wan.dns=8.8.8.8;
	uci -q delete network.wan6; uci commit network; /etc/init.d/network reload"
for _ in $(seq 1 30); do
	r "ping -c 1 -W 1 10.99.0.1" > /dev/null 2>&1 && break
	sleep 1
done
if ! r "ping -c 1 -W 2 10.99.0.1" > /dev/null; then
	r "ip addr; ip route; uci show network.wan; logread | grep -v dropbear | tail -n 20" || true
	fail "the router does not reach its WAN"
fi

page() { lan curl -s -m "${2:-$((10 * SLOW))}" "http://$1:8080/" || true; }
say "before: the destination is out of reach, as behind a censor"
[ -z "$(page "$ORIGIN" 5)" ] || fail "the LAN device reaches the destination without the tunnel"

say "installing, the release fetched by the router"
r "wget -q -O /tmp/install-openwrt.sh http://10.99.0.1:8000/install-openwrt.sh"
[ -n "$link" ] || fail "no link was made"
# The resolver may still be starting again after the WAN changed.
for _ in $(seq 1 $((15 * SLOW))); do
	r "nslookup downloads.openwrt.org > /dev/null 2>&1" && break
	sleep 2
done
r "nslookup downloads.openwrt.org > /dev/null" || fail "the router does not reach the internet, for its packages"
# What the installer did is traced, to show where it stopped if it did.
out=$(r "sh -x /tmp/install-openwrt.sh -from http://10.99.0.1:8000 -set health.targets=$ORIGIN:8080 \
	-set tun.dns=tcp://10.99.0.1:5300 '$link' 2> /tmp/install.trace" 2>&1) || {
	echo "$out"
	echo "--- what it did, last lines ---"
	r "tail -n 40 /tmp/install.trace" || true
	fail "the installer failed"
}
echo "$out"
grep -q "^Fetching http://10.99.0.1:8000/novra-linux-$ARCH" <<< "$out" || fail "the installer did not fetch the release"
grep -q "installing kmod-tun from OpenWrt's packages" <<< "$out" && echo "(the TUN driver came from OpenWrt's packages)"
grep -q "^connected: " <<< "$out" || fail "the installer did not see the service connected"
r "ls -l /usr/bin/novra; df -h /overlay | tail -n 1"
# What the program asks of the kernel, the kernel takes as it is.
warned=$(r "dmesg | grep \"netlink: 'novra'\"" || true)
[ -z "$warned" ] || fail "the kernel found fault with what the program sent it: $warned"

say "the LAN device and the router, through the tunnel"
got=$(page "$ORIGIN")
[ "$got" = "novra-openwrt-page" ] || fail "the LAN device got '$got' from the destination"
echo "by address: $got"
# The name is asked of the router, as a LAN device does; this machine's
# own way of resolving names is not the LAN device's.
addr=$(lan dig +short +time=$((5 * SLOW)) +tries=2 @192.168.1.1 "$NAME" A || true)
if [ "$addr" != "$ORIGIN" ]; then
	lan dig +time=5 +tries=1 @192.168.1.1 "$NAME" A || true
	r "logread -e dnsmasq | tail -n 15; logread -e novra | tail -n 15" || true
	echo "--- the resolver on the WAN side ---"
	cat "$WORK/servers.log" || true
	fail "the router's resolver answered '$addr' for $NAME"
fi
got=$(lan curl -s -m $((10 * SLOW)) --resolve "$NAME:8080:$addr" "http://$NAME:8080/" || true)
[ "$got" = "novra-openwrt-page" ] || fail "the LAN device got '$got' from the destination by name"
echo "by name, the router's resolver asked through the tunnel: $got"
got=$(r "wget -q -O- http://$ORIGIN:8080/" || true)
[ "$got" = "novra-openwrt-page" ] || fail "the router itself got '$got'"
echo "the router's own traffic: $got"
got=$(lan python3 -c '
import socket, sys
s = socket.create_connection((sys.argv[1], 8081), timeout=20 * int(sys.argv[2]))
s.sendall(b"r" * 1000)
s.shutdown(socket.SHUT_WR)
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    data += chunk
print(data.decode())
' "$ORIGIN" "$SLOW" || true)
[ "$got" = "1000 bytes, to the end" ] || fail "a request whose end is waited for: '$got'"
echo "the end of a request: $got"
# shellcheck disable=SC2016 # it is the router's shell that expands it
r 'NOVRA_DIR=/etc/novra novra status; grep -E "VmRSS|VmHWM" /proc/$(pidof novra)/status; free | head -n 2'

say "after a reboot"
r "reboot" || true
for _ in $(seq 1 60); do
	r true 2> /dev/null || break
	sleep 1
done
up
for _ in $(seq 1 $((60 * SLOW))); do
	r "NOVRA_DIR=/etc/novra novra status" 2> /dev/null | grep -q '^connected' && break
	sleep 2
done
r "NOVRA_DIR=/etc/novra novra status" | grep '^connected' || fail "the service did not connect after a reboot"
got=$(page "$ORIGIN")
[ "$got" = "novra-openwrt-page" ] || fail "after a reboot the LAN device got '$got'"
echo "after a reboot: $got"

say "kept compressed, the profile kept"
# /tmp went with the reboot.
r "wget -q -O /tmp/install-openwrt.sh http://10.99.0.1:8000/install-openwrt.sh"
r "cp /usr/bin/novra /tmp/novra-given"
out=$(r "sh /tmp/install-openwrt.sh -compressed -binary /tmp/novra-given" 2>&1) || {
	echo "$out"
	fail "installing compressed failed"
}
echo "$out" | tail -n 12
r "ls -l /usr/lib/novra/novra.gz /tmp/novra && head -n 2 /usr/bin/novra"
got=$(page "$ORIGIN")
[ "$got" = "novra-openwrt-page" ] || fail "kept compressed, the LAN device got '$got'"
echo "kept compressed: $got"

say "removing it"
r "sh /tmp/install-openwrt.sh -uninstall"
[ -z "$(page "$ORIGIN" 5)" ] || fail "removed, the LAN device still reaches the destination through the tunnel"
[ "$(r "uci show firewall | grep -c novra" || true)" = 0 ] || fail "removed, the firewall still has the zone"
[ -z "$(r "ip rule | grep -E '^1094[0-4]:'" || true)" ] || fail "removed, the routing rules are still there"
r "test ! -e /usr/bin/novra && test ! -e /etc/init.d/novra && test -d /etc/novra" || fail "removed, files are left, or the profiles are gone"
got=$(lan curl -s -m 10 -o /dev/null -w '%{http_code}' http://10.99.0.1:8000/sha256sums.txt || true)
[ "$got" = 200 ] || fail "removed, the LAN device does not reach the WAN as before: $got"

say "a router without the TUN driver, and without the internet"
# The driver's package, fetched while the router still can; then the
# driver taken away, and the internet. The package lists went with the
# reboot, as they live in /tmp.
# OpenWrt's server is sometimes busy for a while: it is asked again.
if r "command -v apk" > /dev/null; then
	fetch_kmod="cd /tmp && apk update > /dev/null && apk fetch kmod-tun > /dev/null"
	remove_kmod="apk del kmod-tun > /dev/null"
else
	fetch_kmod="cd /tmp && opkg update > /dev/null && opkg download kmod-tun > /dev/null"
	remove_kmod="opkg remove kmod-tun > /dev/null"
fi
fetched=""
for attempt in 1 2 3 4 5 6 7 8; do
	if r "$fetch_kmod"; then
		fetched=1
		break
	fi
	echo "(OpenWrt's server did not give the package lists, attempt $attempt; again in 20 s)"
	sleep 20
done
[ -n "$fetched" ] || fail "kmod-tun could not be fetched from OpenWrt's server"
r "$remove_kmod"
r "rmmod tun 2> /dev/null; ls /tmp/kmod-tun*"
kmod=$(r "ls /tmp/kmod-tun*" | head -n 1)
ip netns exec inet ip route del default
if r "test -c /dev/net/tun"; then
	echo "(the driver's device is still there after its package went: the file is not needed here)"
fi
out=$(r "sh /tmp/install-openwrt.sh -binary /tmp/novra-given -kmod $kmod" 2>&1) || {
	echo "$out"
	fail "installing with the driver from a file failed"
}
echo "$out" | tail -n 12
got=$(page "$ORIGIN")
[ "$got" = "novra-openwrt-page" ] || fail "with the driver from a file, the LAN device got '$got'"
echo "with the driver from a file, offline: $got"
r "sh /tmp/install-openwrt.sh -uninstall -purge"
r "test ! -e /etc/novra" || fail "purged, the profiles are still there"

say "all well on OpenWrt $VERSION, $TARGET"
