#!/bin/bash
# soonslow.sh VERSION TIMES: a healthy network, a phone that knows nothing; the logs of the slow ones are kept
v=$1
cd /home/claude/relay/q
for n in $(seq $2); do
rm -rf slow-$v; mkdir -p slow-$v/server
t=$(../netlab-quiet3 -name "x" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/slow-$v/home -server-dir $PWD/slow-$v/server -net "mobile 432-35" -events -keep slow-$v.log -for 2s 2>&1 | grep -E "connected \(" | sed -E "s/^ +([0-9.]+) connected \(([^)]*)\).*/\1/")
echo -n "$t "
if python3 -c "import sys; sys.exit(0 if float('$t' or 9)>1.4 else 1)"; then cp slow-$v.log slow-$v-$n.keep; fi
done; echo
