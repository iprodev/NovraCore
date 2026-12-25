#!/bin/bash
# onlyform.sh RUNS WAY...: all the ways, the server itself and HTTP/3 never answered, and one form open through the CDN.
runs=$1; shift
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
for w in "$@"; do for ans in ${ANS:-reset page}; do for f in ${FORMS:-split disorder records}; do for r in $(seq $runs); do
 echo "bin/netlab-new -client bin/${CLIENT:-client-first} -server bin/${SERVER:-server-first} -way $w -resets cdn.lab.test -reads only:$f -answers $ans -dark ${DARK:-server,cdn-udp} -loss 0 -rtt 100ms -for 3s -wait 60s -name '$w only $f, $ans' -keep logs/of-$w-$f-$ans-$r.log $EXTRA"
done; done; done; done | xargs -d '\n' -P ${P:-3} -I{} timeout 100 bash -c '{} 2>&1 | grep -E "connected in"' | sed -E 's/ +messages.*connected in ([0-9.]+) s.*/ \1/' | cut -c1-170 | python3 -c "
import sys,collections,statistics
d=collections.defaultdict(list)
for l in sys.stdin:
    try: k,v=l.rsplit(None,1); d[k.strip()].append(float(v))
    except ValueError: print(l.strip()[:170])
for k,v in sorted(d.items()): print(f'{k:40s} {len(v)} runs: mid {statistics.median(v):.2f} s, {min(v):.2f} to {max(v):.2f}')
"
