#!/bin/bash
# dnsonly.sh RUNS CLIENT:SERVER...: how soon a client is connected where every TCP connection is stopped after 40 to 56 packets, and UDP gets through for DNS alone.
runs=$1; shift
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
for r in $(seq $runs); do for v in "$@"; do c=${v%%:*} s=${v##*:}; echo "bin/netlab-new -client bin/$c -server bin/$s -way real-dns -rule count -of tcp -count 40-56 -dark udp -loss 0.2 -rtt 140ms -for 1s -wait 110s -name '$c' -keep logs/dns-$c-$r.log"; done; done | xargs -d '\n' -P 3 -I{} timeout 150 bash -c '{} >/dev/null 2>&1'
for v in "$@"; do c=${v%%:*}; for r in $(seq $runs); do python3 - logs/dns-$c-$r.log $c <<'PY'
import re,sys,datetime
t0=None; at=None; k=0; dns=None
for l in open(sys.argv[1]):
    m=re.match(r'time=(\S+) level=\S+ msg="?([^"]*)"?(.*)',l)
    if not m: continue
    t=datetime.datetime.fromisoformat(m[1].replace('Z','+00:00')).timestamp()
    if 'trying a chain' in m[2]: t0=t0 or t; k+=1; last=t-t0
    if m[2].startswith('connected') and at is None:
        print(sys.argv[2],'%.1f s'%(t-t0),re.search(r'chain="relay > ([^>]+)',m[3])[1],'after',k,'tries; the last began at %.1f'%last); at=t
if at is None: print(sys.argv[2],'not connected',k)
PY
done; done
