#!/bin/bash
# allstop.sh VERSION NAME: every connection, over whatever, stops after 26 packets
v=$1; n=$2; shift 2
cd /home/claude/relay/q
rm -rf run-$v-$n; cp -r known-107 run-$v-$n
../netlab-quiet2 -name "$v: $n" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/run-$v-$n/home -server-dir $PWD/run-$v-$n/server -net "mobile 432-35" -keep $v-$n.log -rule count -count 26 -events "$@"
