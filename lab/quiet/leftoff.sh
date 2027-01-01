#!/bin/bash
# leftoff.sh VERSION NAME: quic:stun went unanswered four times; then it has the session for ten seconds and more, the user disconnects, and connects again a few seconds after
v=$1; n=$2
cd /home/claude/relay/q
rm -rf run-$v-$n; cp -r known-107 run-$v-$n
for k in 1 2; do
../netlab-quiet3 -name "$v: $n, $k" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/run-$v-$n/home -server-dir $PWD/run-$v-$n/server -net "mobile 432-35" -keep $v-$n-$k.log -alone cdn,stun -rule count -count 18 -of cdn-tcp -events -for $((28-k*10))s 2>&1 | grep -E "connected at|moved"
done
grep "trying a chain" $v-$n-2.log | head -3 | cut -c1-110
