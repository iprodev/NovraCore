#!/bin/bash
# bytesx.sh VERSION HOME-OF: the same as bytes.sh's later runs, from what the other version's phone knew
v=$1; h=$2
cd /home/claude/relay/q
for n in 1 2 3 4 5; do rm -rf bytesx-$v-n; cp -r bytes-$h bytesx-$v-n
../netlab-quiet3 -name "$v with $h's memory, $n" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/bytesx-$v-n/home -server-dir $PWD/bytesx-$v-n/server -net "mobile 432-35" -rule bytes -bytes 75000-105000 -events -keep bytesx-$v-$n.log -for 12s 2>&1 | grep -E "messages.*pages|connected \("; done
