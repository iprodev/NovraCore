#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Installs the Novra client on an OpenWrt router, as a service that takes
# the traffic of the router and of every device behind it through the
# tunnel of a link. The devices need nothing installed and nothing set.
#
#   wget -O- https://github.com/iprodev/NovraCore/releases/download/v0.23.0/install-openwrt.sh |
#     sh -s -- 'novra://...'
#
# Run again with another link, it changes the profile; with none, fetched
# as above, it brings the program to the newest release and keeps what is
# set.
# `sh install-openwrt.sh -help` says the rest.
#
# What it puts on the router: the program in /usr/bin (or, where flash is
# short, compressed in /usr/lib/novra and unpacked into memory at each
# start), its profiles and settings in /etc/novra, a procd service, and a
# firewall zone for the tunnel device that the LAN may forward to.
set -euf

REPO=https://github.com/iprodev/NovraCore
# The release this script came with, written in when the release is made,
# so that the script and the program it installs are of one version. Empty
# here: ROUTERS, the last release that has the programs for routers (since
# v0.24.0 releases carry the Android programs alone, for now).
RELEASE=
ROUTERS=v0.23.0
BIN=/usr/bin/novra
PACKED=/usr/lib/novra/novra.gz
UNPACKED=/tmp/novra
DIR=/etc/novra
SERVICE=/etc/init.d/novra
PROFILE_D=/etc/profile.d/novra.sh
KEEP=/lib/upgrade/keep.d/novra
DEVICE=novra0

usage() {
	cat << EOF
usage: install-openwrt.sh [options] [LINK]
       install-openwrt.sh -uninstall [-purge]

Installs the Novra client as a service on this router: the router and every
device behind it go through the tunnel of LINK. Run again, it brings the
program to its release and keeps the profiles and settings.

  LINK              a novra:// link, or a file that holds one
  -set NAME=VALUE   a setting, as \`novra settings set NAME VALUE\`; may be
                    given more than once, for example
                    -set routing.direct=iran to reach Iran directly
  -version vX.Y.Z   the release to install (if not given, the one this
                    script came with, or the latest)
  -from URL         where the release's files are, if not on GitHub
  -binary FILE      install this file instead of fetching a release, as
                    where GitHub cannot be reached
  -compressed       keep the program compressed on flash, and unpack it
                    into memory at each start (done anyway where flash is
                    short)
  -kmod FILE        the kernel's TUN driver, kmod-tun, as a package file of
                    this firmware, for a router that does not have it and
                    cannot reach OpenWrt's packages to get it

  -uninstall        remove the service, the program and the firewall zone;
                    the profiles and settings stay
  -purge            with -uninstall: remove the profiles and settings too

$REPO
EOF
}

say() { printf '%s\n' "$*"; }

fail() {
	printf 'install: %s\n' "$*" >&2
	exit 1
}

fetch() {
	if command -v uclient-fetch > /dev/null 2>&1; then
		uclient-fetch -q -O "$2" "$1"
	elif command -v curl > /dev/null 2>&1; then
		curl -fsSL --retry 3 -o "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi
}

# goarch says which release of the program this router runs: its own name
# for its processor, from what OpenWrt says it is.
goarch() {
	arch=$(sed -n "s/^DISTRIB_ARCH='\{0,1\}\([^']*\)'\{0,1\}$/\1/p" /etc/openwrt_release)
	case "$arch" in
	x86_64) echo amd64 ;;
	aarch64_*) echo arm64 ;;
	arm_cortex-a*) echo arm ;; # ARMv7 and later
	mipsel_*) echo mipsle ;;
	mips_*) echo mips ;;
	*) return 1 ;;
	esac
}

# rules removes the routing rules of the tunnel device, which the service
# removes itself when it stops; these are of one that was killed.
rules() {
	for family in inet inet6; do
		for pref in 10940 10941 10942 10943 10944; do
			while ip -f "$family" rule del pref "$pref" 2> /dev/null; do :; done
		done
	done
}

firewall() {
	uci -q delete firewall.novra || true
	uci -q delete firewall.novra_lan || true
	if [ "$1" = on ]; then
		uci set firewall.novra=zone
		uci set firewall.novra.name=novra
		uci add_list firewall.novra.device="$DEVICE"
		uci set firewall.novra.input=REJECT
		uci set firewall.novra.output=ACCEPT
		uci set firewall.novra.forward=REJECT
		uci set firewall.novra_lan=forwarding
		uci set firewall.novra_lan.src=lan
		uci set firewall.novra_lan.dest=novra
	fi
	uci commit firewall
	/etc/init.d/firewall reload > /dev/null 2>&1 || true
}

# opkg_file installs a package file with opkg. Where opkg's package lists
# name the same package, it fetches that one instead of taking the file,
# which a router without the internet cannot do: the file is installed
# with no lists to look in.
opkg_file() {
	lists=$(mktemp -d /tmp/novra-lists.XXXXXX)
	sed '/^lists_dir /d' /etc/opkg.conf > "$lists.conf"
	echo "lists_dir ext $lists" >> "$lists.conf"
	if opkg -f "$lists.conf" install "$1"; then installed=0; else installed=1; fi
	rm -rf "$lists" "$lists.conf"
	return "$installed"
}

uninstall() {
	if [ -x "$SERVICE" ]; then
		"$SERVICE" stop > /dev/null 2>&1 || true
		"$SERVICE" disable > /dev/null 2>&1 || true
	fi
	rules
	rm -f "$SERVICE" "$BIN" "$PACKED" "$UNPACKED" "$PROFILE_D" "$KEEP"
	rmdir /usr/lib/novra 2> /dev/null || true
	firewall off
	if [ -n "$1" ]; then
		rm -rf "$DIR"
		say "Novra is removed from this router, with its profiles and settings."
	else
		say "Novra is removed from this router. Its profiles and settings are still in $DIR; -uninstall -purge removes them too."
	fi
}

# The service, as procd runs it.
write_service() {
	cat > "$SERVICE" << 'EOF'
#!/bin/sh /etc/rc.common
# Novra: the router and the devices behind it through a tunnel.
# Written by install-openwrt.sh; `novra status` says how it stands.

START=99
STOP=10
USE_PROCD=1

start_service() {
	# A soft limit for the memory the program keeps, a quarter of what
	# the router has: it collects its garbage sooner as it gets near.
	total=$(sed -n 's/^MemTotal: *\([0-9]*\) kB$/\1/p' /proc/meminfo)
	limit=$(( ${total:-262144} / 4 / 1024 ))
	[ "$limit" -ge 24 ] || limit=24

	procd_open_instance
	procd_set_param command /usr/bin/novra service -dir /etc/novra
	procd_set_param env NOVRA_DIR=/etc/novra HOME=/root GOMEMLIMIT="${limit}MiB"
	procd_set_param respawn 3600 5 0
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}
EOF
	chmod 0755 "$SERVICE"
}

# Where the program is kept compressed, /usr/bin/novra unpacks it into
# memory the first time after a start of the router, and runs it there.
write_unpacker() {
	cat > "$BIN" << EOF
#!/bin/sh
# Novra, kept compressed on flash ($PACKED) and run from memory.
if [ ! -x $UNPACKED ]; then
	gzip -dc $PACKED > $UNPACKED.\$\$ && chmod 0755 $UNPACKED.\$\$ && mv -f $UNPACKED.\$\$ $UNPACKED || {
		rm -f $UNPACKED.\$\$
		echo "novra: the program could not be unpacked into memory" >&2
		exit 1
	}
fi
exec $UNPACKED "\$@"
EOF
	chmod 0755 "$BIN"
}

# connected waits for the service to connect, and says how it stands.
connected() {
	tries=60
	while [ "$tries" -gt 0 ]; do
		if NOVRA_DIR="$DIR" "$BIN" status 2> /dev/null | grep -q '^connected'; then
			NOVRA_DIR="$DIR" "$BIN" status
			return 0
		fi
		tries=$((tries - 1))
		sleep 2
	done
	NOVRA_DIR="$DIR" "$BIN" status 2>&1 || true
	say "Its last lines:"
	logread -e novra 2> /dev/null | tail -n 15 || true
	return 1
}

main() {
	link=
	version=$RELEASE
	from=
	binary=
	kmod=
	compressed=
	removing=
	purging=
	settings=

	while [ $# -gt 0 ]; do
		case "$1" in
		-set | -version | -from | -binary | -kmod)
			[ $# -ge 2 ] || fail "$1 needs a value"
			case "$1" in
			-set)
				case "$2" in
				*=*) ;;
				*) fail "-set takes NAME=VALUE, as -set routing.direct=iran" ;;
				esac
				settings="$settings
$2"
				;;
			-version) version=$2 ;;
			-from) from=${2%/} ;;
			-binary) binary=$2 ;;
			-kmod) kmod=$2 ;;
			esac
			shift 2
			;;
		-compressed)
			compressed=yes
			shift
			;;
		-uninstall)
			removing=yes
			shift
			;;
		-purge)
			purging=yes
			shift
			;;
		-h | -help | --help)
			usage
			exit 0
			;;
		-*) fail "there is no option $1 (-help lists them)" ;;
		*)
			[ -z "$link" ] || fail "one link at a time; $1 is a second"
			link=$1
			shift
			;;
		esac
	done
	case "$version" in
	'' | v[0-9]*.[0-9]*.[0-9]*) ;;
	*) fail "-version takes a release, as v0.18.0" ;;
	esac
	if [ -z "$removing" ] && [ -n "$purging" ]; then
		fail "-purge goes with -uninstall"
	fi

	[ -f /etc/openwrt_release ] || fail "this is for OpenWrt; on another Linux, take novra from $REPO/releases"
	[ "$(id -u)" = 0 ] || fail "run it as root"
	if ! command -v uci > /dev/null 2>&1 || [ ! -f /etc/rc.common ]; then
		fail "this OpenWrt has no uci or no procd: it is too old or not whole"
	fi

	if [ -n "$removing" ]; then
		uninstall "$purging"
		return
	fi

	arch=$(goarch) || fail "no release is built for this router's processor ($(sed -n 's/^DISTRIB_ARCH=//p' /etc/openwrt_release)): there are releases for x86-64, ARM64, ARMv7 and 32-bit MIPS"
	if [ -z "$link" ] && [ -z "$(find "$DIR/profiles" -name '*.json' 2> /dev/null | head -n 1)" ]; then
		fail "give the link to connect with: sh install-openwrt.sh 'novra://...'"
	fi
	if [ -n "$link" ] && [ -f "$link" ]; then
		link=$(cat "$link")
	fi

	# The tunnel device needs the kernel's TUN driver, which not every
	# firmware has: from the file given, or from OpenWrt's packages.
	[ -z "$kmod" ] || [ -f "$kmod" ] || fail "there is no file $kmod"
	if [ ! -c /dev/net/tun ]; then
		modprobe tun > /dev/null 2>&1 || insmod tun > /dev/null 2>&1 || true
	fi
	if [ ! -c /dev/net/tun ]; then
		if [ -n "$kmod" ]; then
			say "The kernel's TUN driver is missing; installing it from $kmod."
			if command -v apk > /dev/null 2>&1; then
				apk add --allow-untrusted "$kmod" || true
			else
				opkg_file "$kmod" || true
			fi
		else
			say "The kernel's TUN driver is missing; installing kmod-tun from OpenWrt's packages."
			if command -v apk > /dev/null 2>&1; then
				if apk update > /dev/null 2>&1; then apk add kmod-tun > /dev/null 2>&1 || true; fi
			elif command -v opkg > /dev/null 2>&1; then
				if opkg update > /dev/null 2>&1; then opkg install kmod-tun > /dev/null 2>&1 || true; fi
			fi
		fi
		modprobe tun > /dev/null 2>&1 || true
		if [ ! -c /dev/net/tun ]; then
			firmware=$(sed -n "s/^DISTRIB_DESCRIPTION='\{0,1\}\([^']*\)'\{0,1\}$/\1/p" /etc/openwrt_release)
			target=$(sed -n "s/^DISTRIB_TARGET='\{0,1\}\([^']*\)'\{0,1\}$/\1/p" /etc/openwrt_release)
			fail "the kernel's TUN driver (kmod-tun) is not on this router and could not be installed. Get the kmod-tun package of this firmware ($firmware, $target) where OpenWrt's packages can be reached, and give it with -kmod FILE; or choose kmod-tun in the OpenWrt Firmware Selector when making the firmware"
		fi
	fi

	work=$(mktemp -d /tmp/novra-install.XXXXXX)
	trap 'rm -rf "$work"' EXIT

	# The program: a file that was given, or a release, fetched and
	# compared with the checksums of that release.
	if [ -n "$binary" ]; then
		[ -f "$binary" ] || fail "there is no file $binary"
		cp "$binary" "$work/novra"
	else
		if [ -z "$from" ]; then
			from=$REPO/releases/download/${version:-$ROUTERS}
		fi
		file=novra-linux-$arch
		say "Fetching $from/$file"
		fetch "$from/$file" "$work/novra" || fail "the program could not be fetched from $from"
		fetch "$from/sha256sums.txt" "$work/sha256sums.txt" || fail "the checksums of the release could not be fetched from $from"
		want=$(sed -n "s/^\([0-9a-f]\{64\}\) [ *]$file\$/\1/p" "$work/sha256sums.txt" | head -n 1)
		got=$(sha256sum "$work/novra" | cut -d' ' -f1)
		[ -n "$want" ] || fail "the checksums of the release do not name $file"
		[ "$want" = "$got" ] || fail "what was fetched is not what the checksums of the release name: $got, not $want"
	fi
	chmod 0755 "$work/novra"
	is=$("$work/novra" version 2>&1) || fail "the program does not run on this router ($is): is it novra-linux-$arch of a release?"
	case "$is" in
	novra\ *) ;;
	*) fail "what was given is not the novra program: $is" ;;
	esac

	# What is running stops before anything is changed under it.
	if [ -x "$SERVICE" ]; then
		"$SERVICE" stop > /dev/null 2>&1 || true
	fi
	rules

	# Where flash is short, the program is kept compressed.
	size=$(wc -c < "$work/novra")
	free=$(df -k /usr/lib | awk 'NR == 2 { print $4 }')
	old=0
	[ ! -f "$BIN" ] || old=$(wc -c < "$BIN")
	[ ! -f "$PACKED" ] || old=$((old + $(wc -c < "$PACKED")))
	room=$(((${free:-0} * 1024) + old))
	if [ -z "$compressed" ] && [ "$room" -lt $((size + 1048576)) ]; then
		say "Flash is short ($((room / 1048576)) MB free for a program of $((size / 1048576)) MB): it is kept compressed, and unpacked into memory at each start."
		compressed=yes
	fi
	rm -f "$BIN" "$PACKED" "$UNPACKED"
	if [ -n "$compressed" ]; then
		mkdir -p /usr/lib/novra
		gzip -9 -c "$work/novra" > "$PACKED.new" || {
			rm -f "$PACKED.new"
			fail "there is no room on flash even for the program compressed"
		}
		mv -f "$PACKED.new" "$PACKED"
		write_unpacker
	else
		cp "$work/novra" "$BIN.new" || {
			rm -f "$BIN.new"
			fail "there is no room on flash for the program ($((size / 1048576)) MB)"
		}
		mv -f "$BIN.new" "$BIN"
	fi

	# The profiles and settings, and the command line's way to them.
	mkdir -p "$DIR"
	chmod 0700 "$DIR"
	export NOVRA_DIR="$DIR"
	if [ -n "$link" ]; then
		id=$("$BIN" profile add -replace "$link") || fail "the link could not be read"
		"$BIN" settings set connect_on_start "$id" > /dev/null
	fi
	"$BIN" settings set tun.enabled true > /dev/null
	"$BIN" settings set socks5.listen off > /dev/null
	printf '%s\n' "$settings" | while IFS= read -r pair; do
		[ -n "$pair" ] || continue
		"$BIN" settings set "${pair%%=*}" "${pair#*=}" > /dev/null || exit 1
	done || fail "a setting given with -set could not be set"
	mkdir -p "$(dirname "$PROFILE_D")" "$(dirname "$KEEP")"
	printf 'export NOVRA_DIR=%s\n' "$DIR" > "$PROFILE_D"
	printf '%s/\n' "$DIR" > "$KEEP"

	write_service
	firewall on
	"$SERVICE" enable
	"$SERVICE" start

	say
	say "$is"
	say "It runs as the service novra, and takes this router and the devices"
	say "behind it through the tunnel."
	say
	if connected; then
		say
		say "Everything the LAN sends goes through the tunnel now."
	else
		say
		say "It is not connected yet. It keeps trying; \`novra status\` says how it"
		say "stands, and \`logread -e novra -f\` what it does."
	fi
	say
	say "The command line: novra status, novra log, novra settings (log in"
	say "again, or run: export NOVRA_DIR=$DIR). Removing it:"
	say "  sh install-openwrt.sh -uninstall"
}

# Nothing runs before the whole script has arrived.
main "$@"
