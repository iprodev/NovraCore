#!/bin/bash
# hop.sh BUILD N [flags]: N runs at once of the hopping way on a line that stops each port after 57 packets
b=$1; n=$2; shift 2
for i in $(seq 1 $n); do ( ./bin/netlab -client bin/client-${b%%+*} -server bin/server-${b##*+} -kinds hop -name "hop-$b-$i" -for 45s -cpu -wait 60s -rtt 140ms -down 12 -up 3 -loss 0.2 -rule count -count 57-57 -download 1000 -keep logs/hop-$b-$i.log -keep-server logs/hop-$b-$i-srv.log "$@" > /tmp/hop-$b-$i.txt 2>&1 ) & sleep 1; done; wait
for i in $(seq 1 $n); do python3 - $b $i <<'P'
import re,sys
b,i=sys.argv[1:]; s=open(f'/tmp/hop-{b}-{i}.txt').read()
g=lambda p: (re.search(p,s) or [None,'-'])[1]
kb=float(g(r'(\d+) KB in')); print(b,i,'KB/s',g(r'=\s+([\d.]+) KB/s'),'payload KB',kb,'up KB',g(r'up (\d+) KB'),'down KB',g(r'down (\d+) KB'),'ports',g(r'filter: (\d+) conn'),'stopped',g(r'(\d+) stopped'),'packets',g(r'(\d+) packets;'),'pk/KB',round(float(g(r'(\d+) packets;'))/kb,3),'mid',g(r'mid ([\d.]+) s'),'gap',g(r'longest gap\s+([\d.]+)'))
P
done
