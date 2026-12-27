#!/bin/bash
# ports.sh BUILD KINDS RUNS [PORTS]: the network that stops each connection after 124 to 138 packets, where the phone has so few ports
# to connect from (4000) that it soon uses one again: how often the share of short connections came down for that.
cd "${LAB:-.}"; b=$1; export NETLAB=netlab P=${P:-3}
o=logs/ports-$b-$(echo $2 | tr , -)
rm -f $o.jsonl; EXTRA="-client-ports ${4:-4000}" OUT=$o.jsonl bash src/lab/limits.sh $3 small $2 client-$b:server-$b
for r in $(seq $3); do for k in ${2//,/ }; do f=logs/li-small-$k-client-$b-$r; echo "$k $r: $(grep -o 'mid [0-9.]* s, 90 % [0-9.]* s' $f.txt | tail -1); $(grep -o '[0-9]* connections, [0-9]* stopped.*ports stopped' $f.txt | head -1); came down: $(grep -c 'each is to carry less' $f.log)"; done; done
