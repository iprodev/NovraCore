#!/bin/bash
# rightel.sh VERSION NAME HOME-TO-START-FROM [flags]: CDN connections stop after 18 packets, UDP answers where it begins as a call, TCP straight to the server is closed
v=$1; n=$2; from=$3; shift 3
cd /home/claude/relay/q
rm -rf run-$v-$n; cp -r $from run-$v-$n
../netlab-quiet2 -name "$v: $n" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/run-$v-$n/home -server-dir $PWD/run-$v-$n/server -net "mobile 432-35" -keep $v-$n.log -alone cdn,stun -rule count -count 18 -of cdn-tcp -events "$@"
