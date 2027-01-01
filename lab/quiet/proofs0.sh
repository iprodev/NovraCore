#!/bin/bash
# proofs.sh VERSION TIMES: the same from what the phone knew after the first way was stopped, several times
v=$1
cd /home/claude/relay/q
for k in reality ssh; do for n in $(seq $2); do
rm -rf proof-$v-$k; cp -r proof-$v proof-$v-$k
echo -n "$v $k: "; ../netlab-quiet3 -client ../bin/phone-$v -server ../bin/server-107 -kinds scrambled,reality,ssh -home $PWD/proof-$v-$k/home -server-dir $PWD/proof-$v-$k/server -net "mobile 432-35" -alone $k -rule count -count 400 -of server-tcp -download 4 -upload-at 300ms -loss 0 -for 5s -keep proof-$v-$k.log -seconds 2>&1 | grep -E "by the second" | sed 's/.*KB: //; s/ .*/ KB of the user over the first connection/'
done; done
