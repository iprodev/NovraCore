#!/bin/bash
# one.sh TIMES CLIENT:SERVER...: a CDN with eight addresses at the second of which a decoy arrives whatever it goes through (decoys.sh, always): the client connects
# TIMES times in a row and keeps what it knows, with whole connections a minute long if FOR says so: how many decoys arrived in all, whether decoys were turned off for the
# network or for the one address, and whether each connection was made.
times=$1; shift
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
for v in "$@"; do c=${v%%:*} s=${v##*:}
 l=logs/one-$c; rm -rf $l.home $l-*.txt $l-*.log; mkdir -p $l.home
 echo "for i in \$(seq $times); do bin/${NETLAB:-netlab-new} -client bin/$c -server bin/$s -kinds cdn -forms whole,decoy -resets cdn.lab.test,chatgpt.com,www.chess.com,auth.vercel.com -cdns 8 -cdn-list 37 -hops 13 -says=false -rtt 100ms -up 0.72 -down 12 -loss 0 -always 2 -for ${FOR:-1s} -wait 60s -name '$c '\$i -home $PWD/$l.home/client -server-dir $PWD/$l.home/server -keep $l-\$i.log > $l-\$i.txt 2>&1; done"
done | xargs -d '\n' -P "${P:-2}" -I{} bash -c '{}'
for v in "$@"; do c=${v%%:*}; l=logs/one-$c
 echo "$c: $times in a row; connected $(cat $l-*.txt | grep -c 'connected in'); decoys arrived $(for i in $(seq $times); do grep -o '[0-9]* decoys arrived' $l-$i.txt | cut -d' ' -f1; done | tr '\n' ' '); off for the network in $(grep -l 'no decoy goes on this network' $l-*.log | wc -l), for the one address in $(grep -l 'no decoy goes to one address' $l-*.log | wc -l); behind a decoy each time: $(grep -h 'msg=connected' $l-*.log | grep -c decoy); took $(grep -ho 'connected in [0-9.]* s' $l-*.txt | cut -d' ' -f3 | tr '\n' ' ')"
done
