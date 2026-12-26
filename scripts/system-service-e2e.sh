#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The engine as the system's service, as packaging/linux has it, under the
# machine's own systemd, driven by an ordinary user. Run as a user who may
# use sudo, on a machine with systemd, Go, curl and python3:
#
#   scripts/system-service-e2e.sh [package|install]
#
# It installs novra, novrad, the unit and the group as a package would and
# lets this user in, or with "install" as the AppImage has it done: novrad
# install, as root through sudo, which makes the group, lets this user in
# and starts the service; moves the service into a network of its own, "client",
# whose way out is a network "inet" with the tunnel's server and a
# destination that refuses whatever does not come from the server; and, as
# this user: adds a profile, connects with the tunnel device, reaches the
# destination through it, may not name a file for the engine to read, and
# disconnects. Then it takes everything away again.
set -euo pipefail

HERE=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
MODE=${1:-package}
case $MODE in package | install) ;; *)
	echo "package or install, not $MODE" >&2
	exit 2
	;;
esac
# (Not in 198.18.0.0/15: what goes there is taken for a name another VPN made up.)
ORIGIN=203.0.113.80
pids=()

say() { echo "== $*"; }
fail() {
	echo "FAILED: $*" >&2
	exit 1
}

finish() {
	status=$?
	if [ "$status" -ne 0 ]; then
		echo "--- the service ---"
		sudo systemctl status novrad --no-pager 2> /dev/null | head -n 20 || true
		sudo journalctl -u novrad --no-pager -n 60 || true
		echo "--- the network client ---"
		sudo ip netns exec client sh -c 'ip -br addr; ip rule; ip route' 2> /dev/null || true
		echo "--- the tunnel's server ---"
		tail -n 30 "$WORK/server.log" 2> /dev/null || true
	fi
	sudo systemctl disable --now novrad > /dev/null 2>&1 || true
	for pid in "${pids[@]}"; do sudo kill "$pid" 2> /dev/null || true; done
	sudo rm -rf /etc/systemd/system/novrad.service.d /usr/lib/systemd/system/novrad.service \
		/usr/lib/sysusers.d/novra.conf /usr/bin/novra /usr/bin/novrad /var/lib/novra \
		/etc/systemd/system/novrad.service /usr/local/lib/novra
	sudo systemctl daemon-reload || true
	sudo ip netns del client 2> /dev/null || true
	sudo ip netns del inet 2> /dev/null || true
	exit "$status"
}
trap finish EXIT

# What the destination answers to the network client, or nothing.
asked() { sudo ip netns exec client curl -s -m 10 "http://$ORIGIN:8080/" || true; }

say "the programs"
cd "$HERE"
for program in novra novrad; do
	CGO_ENABLED=0 go build -trimpath -o "$WORK/$program" "./cmd/$program"
done
go build -o "$WORK/tunnelserver" ./internal/e2e/tunnelserver

say "the networks: client, and inet with the server and the destination"
sudo ip netns add client
sudo ip netns add inet
sudo ip link add vc0 type veth peer name vc1
sudo ip link set vc0 netns client
sudo ip link set vc1 netns inet
sudo ip netns exec client sh -c "ip link set lo up; ip link set vc0 up; ip addr add 10.99.0.2/24 dev vc0; ip route add default via 10.99.0.1"
sudo ip netns exec inet sh -c "ip link set lo up; ip link set vc1 up; ip addr add 10.99.0.1/24 dev vc1; ip addr add $ORIGIN/32 dev lo"
sudo ip netns exec inet iptables -A INPUT -s 10.99.0.2 -d "$ORIGIN" -j DROP
mkdir "$WORK/www" && echo "novra-service-page" > "$WORK/www/index.html"
(cd "$WORK/www" && exec sudo ip netns exec inet python3 -m http.server 8080 --bind "$ORIGIN") > /dev/null 2>&1 &
pids+=($!)
"$WORK/tunnelserver" -key "$WORK/key" -keygen
# shellcheck disable=SC2024 # the log is this user's file
sudo ip netns exec inet "$WORK/tunnelserver" -key "$WORK/key" -zone t.example -listen 10.99.0.1:53 > "$WORK/server.log" 2>&1 &
pids+=($!)
link=$("$WORK/tunnelserver" -key "$WORK/key" -zone t.example -link 10.99.0.1:53)
sleep 1
[ -z "$(asked)" ] || fail "the client reaches the destination without the tunnel"

if [ "$MODE" = package ]; then
	say "installed as a package installs it"
	sudo install -m 0755 "$WORK/novra" "$WORK/novrad" /usr/bin/
	sudo install -m 0644 packaging/linux/novrad.service /usr/lib/systemd/system/novrad.service
	sudo install -m 0644 packaging/linux/novra.sysusers /usr/lib/sysusers.d/novra.conf
	sudo systemd-sysusers novra.conf
	sudo usermod -aG novra "$(id -un)"
	sudo install -d -m 0700 /var/lib/novra
else
	say "installed by novrad install, as the AppImage has it done"
	getent group novra > /dev/null && fail "the group novra is there before novrad install"
	sudo "$WORK/novrad" install
	systemctl is-active --quiet novrad || fail "novrad install did not start the service"
	id -nG "$(id -un)" | grep -qw novra || getent group novra | grep -q "$(id -un)" || fail "novrad install did not let this user in"
	[ -x /usr/local/lib/novra/novrad ] || fail "novrad install put no engine in /usr/local/lib/novra"
	sudo systemctl stop novrad
	sudo install -m 0755 "$WORK/novra" /usr/bin/
fi
sudo novra settings set -dir /var/lib/novra tun.enabled true > /dev/null
sudo novra settings set -dir /var/lib/novra socks5.listen off > /dev/null
sudo novra settings set -dir /var/lib/novra health.targets "$ORIGIN:8080" > /dev/null
sudo mkdir -p /etc/systemd/system/novrad.service.d
printf '[Service]\nNetworkNamespacePath=/run/netns/client\n' | sudo tee /etc/systemd/system/novrad.service.d/netns.conf > /dev/null
sudo systemctl daemon-reload
sudo systemctl enable novrad
sudo systemctl restart novrad
systemd-analyze security novrad --no-pager 2> /dev/null | tail -n 1 || true

say "driven by this user, let in by the user database"
for _ in $(seq 1 50); do
	novra status > /dev/null 2>&1 && break
	sleep 0.2
done
novra status | grep -q '^idle' || fail "this user is not answered: $(novra status 2>&1 || true)"
id=$(novra profile add "$link")
said=$(novra settings set routing.lists '{"x":"/etc/shadow"}' 2>&1 || true)
grep -q "only its own user or root may name them" <<< "$said" || fail "this user named a file for the engine to read: $said"
novra up "$id" || fail "the profile did not connect"
novra status
[ "$(asked)" = "novra-service-page" ] || fail "connected, the destination is not reached through the tunnel"
novra down
[ -z "$(asked)" ] || fail "disconnected, the destination is still reached"
[ -z "$(sudo ip netns exec client ip rule | grep -E '^1094[0-4]:' || true)" ] || fail "the tunnel's routing stayed after disconnecting"

say "stopped, the service takes its routing with it"
novra up "$id" > /dev/null
sudo systemctl stop novrad
[ -z "$(sudo ip netns exec client ip rule | grep -E '^1094[0-4]:' || true)" ] || fail "the tunnel's routing stayed after the service stopped"
[ -z "$(asked)" ] || fail "stopped, the destination is still reached"

if [ "$MODE" = install ]; then
	say "taken off by novrad uninstall"
	sudo "$WORK/novrad" uninstall
	[ ! -e /etc/systemd/system/novrad.service ] || fail "the unit outlived novrad uninstall"
	[ ! -e /usr/local/lib/novra/novrad ] || fail "the engine outlived novrad uninstall"
	sudo test -d /var/lib/novra || fail "novrad uninstall took the profiles away"
	sudo rm -rf /etc/systemd/system/novrad.service.d
	sudo systemctl daemon-reload
fi
say "all well"
