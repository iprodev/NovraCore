#!/bin/bash
# healthy.sh VERSION NAME: nothing in the way
v=$1; n=$2; shift 2
cd /home/claude/relay/q
rm -rf run-$v-$n; cp -r b2-$v run-$v-$n
../netlab-quiet3 -name "$v: $n" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/run-$v-$n/home -server-dir $PWD/run-$v-$n/server -net "mobile 432-35" -keep $v-$n.log -events "$@"
