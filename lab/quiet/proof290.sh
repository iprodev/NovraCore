#!/bin/bash
# proof.sh VERSION [flags]: a way straight to the server (scrambled TCP) was stopped after some 150 KB; then direct TCP stops after 400 packets, and a download is under way: first over REALITY alone, then over SSH alone
v=$1; shift
cd /home/claude/relay/q
rm -rf proof-$v; mkdir -p proof-$v/server
run() { ../netlab-quiet3 -name "$1" -client ../bin/phone-$v -server ../bin/server-107 -kinds scrambled,reality,ssh -home $PWD/$2/home -server-dir $PWD/$2/server -net "mobile 432-35" "${@:3}"; }
run "$v: scrambled, 290 packets" proof-$v -alone scrambled -rule count -count 290 -of server-tcp -download 1 -upload-at 1s -for 12s -keep proof-$v-0.log 2>&1 | grep -E "messages.*pages"
for k in reality ssh; do
rm -rf proof-$v-$k; cp -r proof-$v proof-$v-$k
run "$v: $k, 400 packets" proof-$v-$k -alone $k -rule count -count 400 -of server-tcp -download 4 -upload-at 300ms -for 20s -keep proof-$v-$k.log -seconds "$@" 2>&1 | grep -E "messages.*pages|KB in each|second"
grep -E "stopped|lost|made in its place|filled|another is made" proof-$v-$k.log | grep -v "component=dns\|short connections so far" | head -3 | cut -c1-420
done
