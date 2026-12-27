#!/bin/bash
# again.sh NAME CLIENT:SERVER TIMES NETLAB-FLAGS...: the client connects so many times in a row on the same network, with every way on, and keeps what it learned.
cd "${LAB:-.}"
name=$1 v=$2 times=$3; shift 3; c=${v%%:*} s=${v##*:}
l=logs/again-$name-$c; rm -rf $l.home $l-*.log $l-*.txt; mkdir -p $l.home
for i in $(seq $times); do
 timeout 260 bin/netlab-cap -client bin/$c -server bin/$s -way real "$@" -events -for ${FOR:-15s} -wait 120s -name "$name $i $c" -results logs/again.jsonl -home $PWD/$l.home/client -server-dir $PWD/$l.home/server -keep $l-$i.log > $l-$i.txt 2>&1
 echo "$name $c, time $i: $(grep -o 'messages *[0-9.]* %' $l-$i.txt | head -1), $(grep -o 'connected in [0-9.]* s' $l-$i.txt | head -1)"
done
