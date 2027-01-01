#!/bin/bash
# soon.sh VERSION TIMES: a healthy network, how soon it is connected: a phone that knows the network, and one that knows nothing
v=$1
cd /home/claude/relay/q
for kind in known fresh; do for n in $(seq $2); do
rm -rf soon-$v; if [ $kind = known ]; then cp -r b2-$v soon-$v; else mkdir -p soon-$v/server; fi
../netlab-quiet3 -name "$v $kind $n" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/soon-$v/home -server-dir $PWD/soon-$v/server -net "mobile 432-35" -events -keep soon-$v.log -for 8s 2>&1 | grep -E "connected \(" | sed -E "s/^ +([0-9.]+) connected \(([^)]*)\).*/$v $kind \1 \2/"
done; done
