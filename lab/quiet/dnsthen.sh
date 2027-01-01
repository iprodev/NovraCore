#!/bin/bash
# dnsthen.sh VERSION NAME: DNS alone answers, and after a minute SSH too
v=$1; n=$2; shift 2
cd /home/claude/relay/q
rm -rf run-$v-$n; cp -r b2-$v run-$v-$n
../netlab-quiet3 -name "$v: $n" -client ../bin/phone-${PH:-$v} -server ../bin/server-107 -way real-true-dns -home $PWD/run-$v-$n/home -server-dir $PWD/run-$v-$n/server -net "mobile 432-35" -keep $v-$n.log -alone dns -alone-then dns+ssh@60s -rtt 290ms -events "$@"
