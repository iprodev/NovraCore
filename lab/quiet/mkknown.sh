#!/bin/bash
# mkknown.sh VERSION: a phone that was on the network for some minutes, over short connections, all the other ways tried and none answered
v=$1
cd /home/claude/relay/q
rm -rf known-$v; cp -r short-107 known-$v
../netlab-quiet2 -name "$v: known" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/known-$v/home -server-dir $PWD/known-$v/server -net "mobile 432-35" -keep known-$v.log -alone cdn -rule count -count 26 -of cdn-tcp -events -for 200s -wait 120s 2>&1 | grep -E "connected|moved|messages"
