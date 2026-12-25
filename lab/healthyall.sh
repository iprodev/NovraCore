#!/bin/bash
# healthyall.sh WAY RUNS CLIENT SERVER: how soon a client connects over a healthy line with all the forms, and which it tried.
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
for r in $(seq $2); do
 echo "bin/netlab-new -client bin/$3 -server bin/$4 -way $1 -loss 0 -rtt 100ms -for 2s -wait 30s -name '$1 $3/$4' -keep logs/ha-$1-$3-$r.log $EXTRA"
done | xargs -d '\n' -P ${P:-3} -I{} timeout 60 bash -c '{} 2>&1 | grep -E "connected in"' | sed -E 's/ +messages.*connected in ([0-9.]+) s.*/ \1/' | python3 -c "
import sys,collections,statistics
d=collections.defaultdict(list)
for l in sys.stdin:
    try: k,v=l.rsplit(None,1); d[k.strip()].append(float(v))
    except ValueError: print(l.strip()[:150])
for k,v in d.items(): print(f'{k:36s} {len(v)} runs: mid {statistics.median(v):.2f} s, {min(v):.2f} to {max(v):.2f}')
"
grep -ho 'msg="trying a chain".*' logs/ha-$1-$3-*.log | sort | uniq -c | sort -rn | head -8
