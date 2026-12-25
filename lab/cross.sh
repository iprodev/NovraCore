#!/bin/bash
# cross.sh RUNS: an older app with a newer server's link, and the other way about.
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
G='{"names":["chatgpt.com"],"split":3,"record":9,"forms":["whole","decoy","oob","split","disorder","records","ech","pieces","sni"],"by":{"IR":{"split":1}}}'
for r in $(seq $1); do for v in "client-085 server-085" "client-085 server-first" "client-first server-085" "client-first server-first"; do set -- $v; for w in cdn xhttp every; do
 echo "bin/netlab-new -client bin/$1 -server bin/$2 -way $w -loss 0 -rtt 100ms -for 2s -wait 30s -name '$1, $2: $w, healthy'"
 echo "bin/netlab-new -client bin/$1 -server bin/$2 -way $w -loss 0 -rtt 100ms -for 2s -wait 40s -resets cdn.lab.test -answers reset -name '$1, $2: $w, name cut'"
done; [ "$2" = server-first ] && echo "bin/netlab-new -client bin/$1 -server bin/$2 -way cdn -given '$G' -loss 0 -rtt 100ms -for 2s -wait 40s -resets cdn.lab.test -answers reset -name '$1, $2: cdn, name cut, all of it given'"; done; done | xargs -d '\n' -P 3 -I{} timeout 100 bash -c '{} 2>&1 | grep -E "connected in"' | sed -E 's/ +messages.*connected in ([0-9.]+) s.*/ \1/' | cut -c1-170 | python3 -c "
import sys,collections,statistics
d=collections.defaultdict(list)
for l in sys.stdin:
    try: k,v=l.rsplit(None,1); d[k.strip()].append(float(v))
    except ValueError: print(l.strip()[:170])
for k,v in sorted(d.items()):
  if v: print(f'{k:64s} {len(v)} runs: mid {statistics.median(v):.2f} s, {min(v):.2f} to {max(v):.2f}')
"
