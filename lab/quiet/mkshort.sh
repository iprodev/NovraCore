#!/bin/bash
# mkshort.sh VERSION: what a phone knows that was on that network while UDP was closed too, and went over short connections
v=$1
cd /home/claude/relay/q
rm -rf short-$v; cp -r b2-$v short-$v
for k in 1 2 3; do
  ../netlab-quiet2 -name "$v: short $k" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/short-$v/home -server-dir $PWD/short-$v/server -net "mobile 432-35" -keep short-$v-$k.log -alone cdn -rule count -count 26 -of cdn-tcp -events -for 30s -wait 120s 2>&1 | grep -E "connected|moved|messages"
done
