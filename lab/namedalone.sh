#!/bin/bash
# namedalone.sh RUNS CLIENT:SERVER KIND...: how soon a client that knows nothing connects over one way in all its forms, where its name is
# stopped without a word: after its first packets (choke), or at once (silent), the first, second or fourth name of a decoy being let through.
runs=$1 v=$2; shift 2
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
c=${v%%:*} s=${v##*:}
for k in "$@"; do for r in $(seq $runs); do for n in chatgpt.com www.chess.com hcaptcha.com; do for how in "choke 40-56" "silent 4"; do
 l=logs/nl-$k-$n-${how%% *}-$c-$r.log
 echo "bin/netlab-new -client bin/$c -server bin/$s -kinds $k -forms all -rule name -count ${how##* } -names $n -loss 0 -rtt ${RTT:-140ms} -for 1s -wait 60s -name '$k|${how%% *}|$n' -keep $l $EXTRA"
done; done; done; done | xargs -d '\n' -P ${P:-5} -I{} timeout 100 bash -c '{} 2>&1 | grep -E "connected in"' | sed -E 's/ +messages.*connected in ([0-9.]+) s.*/|\1/; s/ +not connected in.*/|no/' | sort | python3 -c "
import sys,collections
d=collections.defaultdict(list)
for l in sys.stdin:
    p=[x.strip() for x in l.strip().split('|')]
    if len(p)!=4: print(l.strip()[:150]); continue
    d[tuple(p[:3])].append(p[3])
for k,v in d.items(): print('%-6s %-7s %-16s'%k, ' '.join(v))
"
