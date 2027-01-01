#!/bin/bash
# bytes.sh VERSION: the CDN's connections over TCP stop after 75 to 105 KB, all else is open: the first time there, and then five times more, each from what was known after the first
v=$1
cd /home/claude/relay/q
rm -rf bytes-$v; cp -r b2-$v bytes-$v
run() { ../netlab-quiet3 -name "$1" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/$2/home -server-dir $PWD/$2/server -net "mobile 432-35" -rule bytes -bytes 75000-105000 -events -keep $3 "${@:4}" 2>&1 | grep -E "messages.*pages|connected \("; }
run "$v: the first time" bytes-$v bytes-$v-0.log -for 30s
for n in 1 2 3 4 5; do rm -rf bytes-$v-n; cp -r bytes-$v bytes-$v-n; run "$v: then, $n" bytes-$v-n bytes-$v-$n.log -for 12s; done
