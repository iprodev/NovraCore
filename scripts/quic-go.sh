#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Keeps internal/quicgo, the core's own copy of quic-go: the version its
# README.md names, under an import path of the core's and without its tests,
# and with our changes, which are in changes.patch beside it.
#
#   scripts/quic-go.sh news           which versions came since, and which
#                                     security advisories are about ours. To be
#                                     looked at before every release of the core:
#                                     nothing else tells of them, as go.mod does
#                                     not name quic-go
#   scripts/quic-go.sh take v0.67.0   puts that version in the place of ours:
#                                     fetches it, makes our changes, runs
#                                     quic-go's own tests on it, writes the copy
#                                     and runs the core's tests
#   scripts/quic-go.sh changes        writes changes.patch anew, from the copy as
#                                     it was edited, and runs quic-go's own tests
#   scripts/quic-go.sh same           whether the copy is that version with
#                                     changes.patch, and nothing else
#
# Where a change does not fit a newer version any more, take stops and says
# where the version is, with what of the change was refused beside it (.rej).
# Mend it there and run take again with FROM=that folder.
set -euo pipefail
cd "$(dirname "$0")/.."

theirs=github.com/quic-go/quic-go
ours=$(go list -m)/internal/quicgo
copy=internal/quicgo
patch=$PWD/$copy/changes.patch
export GOWORK=off

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

version() { sed -n 's/^Version: \(v[0-9][^ ]*\).*/\1/p' "$copy/README.md"; }

# fetch VERSION FOLDER: that version as it was released.
fetch() {
	local dir
	dir=$(cd "$work" && go mod download -json "$theirs@$1" | sed -n 's/^\t"Dir": "\(.*\)",*$/\1/p')
	[ -n "$dir" ] || { echo "$theirs has no version $1" >&2; exit 1; }
	cp -r "$dir" "$2"
	chmod -R u+w "$2"
}

# packages FOLDER: the folders of quic-go that the core links, on any system.
packages() {
	(cd "$1" && for os in linux windows darwin android; do
		GOOS=$os go list -deps . ./http3
	done | sed -n "s|^$theirs\$|.|p; s|^$theirs/||p" | sort -u)
}

# copied FOLDER INTO: what is kept of a version with our changes. UNCHANGED is
# the same version as it was released: tests it does not have are ours.
copied() {
	local d f
	mkdir -p "$2"
	cp "$1/LICENSE" "$2/"
	for d in $(packages "$1"); do
		for f in "$1/$d"/*.go; do
			case $f in
			*/mockgen.go) continue ;; # for its tests alone
			*_test.go) [ ! -e "$UNCHANGED/$d/$(basename "$f")" ] || continue ;;
			esac
			mkdir -p "$2/$d"
			sed "s|\"$theirs\([/\"]\)|\"$ours\1|g" "$f" >"$2/$d/$(basename "$f")"
		done
	done
	gofmt -w "$2" # the import paths, in another order now
}

# written FOLDER: what is different from the version as it was released.
written() {
	(cd "$1" && diff -ruN unchanged changed | sed 's/^\(---\|+++\) \([^\t]*\)\t.*/\1 \2/; /^diff -ruN /d') || true
}

# changed FOLDER: makes our changes there.
changed() {
	[ ! -s "$patch" ] || (cd "$1" && patch -s -p1 --no-backup-if-mismatch --fuzz=0 <"$patch")
}

# failing FOLDER: which of quic-go's own tests fail there.
failing() {
	(cd "$1" && go test ./... 2>&1 || true) | sed -n 's/^ *--- FAIL: \([^ ]*\).*/\1/p; s/^\(FAIL.*\[build failed\].*\|panic: .*\)/\1/p' | sort -u
}

# own_tests FOLDER: they pass there as they do where nothing was changed.
own_tests() {
	echo "quic-go's own tests, as it was released"
	failing "$UNCHANGED" >"$work/before"
	[ ! -s "$work/before" ] || sed 's/^/  fails on this machine without our changes too: /' "$work/before"
	echo "and with our changes"
	failing "$1" >"$work/after"
	# Some of them go by the clock: what fails is asked twice.
	if comm -13 "$work/before" "$work/after" | grep -q .; then
		failing "$1" >"$work/again"
		if comm -13 "$work/before" "$work/after" | comm -12 - "$work/again" | grep .; then
			echo "these fail with our changes alone" >&2
			exit 1
		fi
	fi
}

UNCHANGED=$work/unchanged

case ${1:-} in
news)
	now=$(version)
	echo "ours is $now"
	newer=$(go list -m -versions "$theirs" | tr ' ' '\n' | grep '^v' | sort -V | sed "1,/^$now\$/d")
	if [ -n "$newer" ]; then echo "newer: "$newer; else echo "there is no newer one"; fi
	curl -fsS --max-time 30 -d "{\"package\":{\"ecosystem\":\"Go\",\"name\":\"$theirs\"},\"version\":\"${now#v}\"}" https://api.osv.dev/v1/query |
		python3 -I -c '
import json, sys
found = json.load(sys.stdin).get("vulns", [])
for v in found:
    fixed = [e["fixed"] for a in v["affected"] for r in a.get("ranges", []) for e in r["events"] if "fixed" in e]
    print("SECURITY:", v["id"], v["published"][:10], v.get("summary", ""), "- mended in", ", ".join(sorted(set(fixed))) or "no version yet")
if not found:
    print("no security advisory is about ours")
sys.exit(1 if found else 0)'
	;;
take)
	new=${2:?which version}
	"$0" same || { echo "the copy was edited: scripts/quic-go.sh changes first" >&2; exit 1; }
	fetch "$new" "$UNCHANGED"
	if [ -n "${FROM:-}" ]; then
		cp -r "$FROM" "$work/changed"
	else
		cp -r "$UNCHANGED" "$work/changed"
		if ! changed "$work/changed"; then
			kept=$(mktemp -d)
			cp -r "$work/changed/." "$kept"
			echo "our changes do not fit $new: mend $kept, then FROM=$kept $0 take $new" >&2
			exit 1
		fi
	fi
	find "$work/changed" -name '*.rej' -o -name '*.orig' | xargs -r rm
	own_tests "$work/changed"
	copied "$work/changed" "$work/copy"
	sed "s/^Version: v[0-9][^ ]*/Version: $new/" "$copy/README.md" >"$work/copy/README.md"
	written "$work" >"$work/copy/changes.patch"
	rm -r "$copy"
	cp -r "$work/copy" "$copy"
	# What it needs of others, at the versions it asks for at least.
	go get "$theirs@$new" && go mod edit -droprequire "$theirs" && go mod tidy
	echo "the core's tests"
	go vet ./... && go test -timeout 30m ./...
	echo "internal/quicgo is $new"
	;;
changes)
	fetch "$(version)" "$UNCHANGED"
	cp -r "$UNCHANGED" "$work/changed"
	changed "$work/changed" # for what of it is in quic-go's own tests, which the copy has not
	(cd "$copy" && find . -name '*.go') | while read -r f; do
		mkdir -p "$work/changed/$(dirname "$f")"
		sed "s|\"$ours\([/\"]\)|\"$theirs\1|g" "$copy/$f" >"$work/changed/$f"
		gofmt -w "$work/changed/$f"
	done
	for d in $(packages "$UNCHANGED"); do
		for f in "$UNCHANGED/$d"/*.go; do
			f=$d/$(basename "$f")
			case $f in *_test.go | */mockgen.go) ;; *) [ -e "$copy/$f" ] || rm "$work/changed/$f" ;; esac
		done
	done
	own_tests "$work/changed"
	written "$work" >"$patch"
	grep '^+++ ' "$patch" || echo "nothing is changed"
	;;
same)
	fetch "$(version)" "$UNCHANGED"
	cp -r "$UNCHANGED" "$work/changed"
	changed "$work/changed"
	copied "$work/changed" "$work/copy"
	cp "$copy/README.md" "$copy/changes.patch" "$work/copy/"
	diff -rq "$work/copy" "$copy" && echo "the copy is $(version) with changes.patch"
	;;
*)
	sed -n '4,25s/^# \{0,1\}//p' "$0"
	exit 2
	;;
esac
