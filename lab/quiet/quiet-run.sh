#!/bin/bash
# quiet-run.sh VERSION NAME [netlab's flags]: a phone that connected here before, then on a network as the flags say
v=$1; n=$2; shift 2
cd /home/claude/relay/q
base=b2-$v
if [ ! -d $base ]; then
  ../netlab-quiet2 -name "$v: healthy" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/$base/home -server-dir $PWD/$base/server -net "mobile 432-35" -for 12s -keep $base-healthy.log -events
fi
rm -rf run-$v-$n; cp -r $base run-$v-$n
../netlab-quiet2 -name "$v: $n" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/run-$v-$n/home -server-dir $PWD/run-$v-$n/server -net "mobile 432-35" -keep $v-$n.log "$@"
