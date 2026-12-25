#!/bin/bash
# healthyforms.sh WAY RUNS: how soon each form alone connects over a healthy line.
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
for r in $(seq $2); do for f in whole split disorder records; do
 echo "bin/netlab-new -client bin/${CLIENT:-client-first} -server bin/${SERVER:-server-first} -way $1 -forms $f -loss 0 -rtt ${RTT:-100ms} -for 1s -wait 12s -name '$1 $f' $EXTRA"
done; done | xargs -d '\n' -P ${P:-3} -I{} timeout 60 bash -c '{} 2>&1 | grep -E "connected in"' | sed -E 's/ +messages.*connected in ([0-9.]+) s.*/ \1/' | python3 -c "
import sys,collections,statistics
d=collections.defaultdict(list)
for l in sys.stdin:
    try: k,v=l.rsplit(None,1); d[k.strip()].append(float(v))
    except ValueError: print(l.strip()[:150])
for k,v in d.items(): print(f'{k:18s} {len(v)} runs: mid {statistics.median(v):.2f} s, {min(v):.2f} to {max(v):.2f}')
"
