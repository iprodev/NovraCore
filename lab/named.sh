#!/bin/bash
# named.sh RUNS WAY CLIENT:SERVER...: how soon a client that knows nothing is connected where the CDN's name is stopped, by a reset, a page, or after its first packets.
runs=$1 way=$2; shift 2
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
declare -A N=([reset]="-resets cdn.lab.test" [page]="-resets cdn.lab.test -answers page" [choke1]="-rule name -count 40-56 -names chatgpt.com" [choke2]="-rule name -count 40-56 -names www.chess.com" [choke4]="-rule name -count 40-56 -names hcaptcha.com" [only-disorder]="-resets cdn.lab.test -reads only:disorder" [only-records]="-resets cdn.lab.test -reads only:records -answers page" [only-split]="-resets cdn.lab.test -reads only:split")
export NETS="${NETS:-reset page choke1 choke2 choke4}"
for r in $(seq $runs); do for v in "$@"; do c=${v%%:*} s=${v##*:}; for n in $NETS; do
 rm -f logs/na-$way-$n-$c-$r.log
 echo "bin/netlab-new -client bin/$c -server bin/$s -way $way ${N[$n]} -dark ${DARK:-server,cdn-udp} -loss ${LOSS:-0} -rtt ${RTT:-100ms} -for 1s -wait 90s -name '$way $n $c' -keep logs/na-$way-$n-$c-$r.log $EXTRA"
done; done; done | xargs -d '\n' -P ${P:-3} -I{} timeout 150 bash -c '{} >/dev/null 2>&1'
python3 - "$runs" "$way" "$@" <<'PY'
import re,sys,datetime,os,statistics
runs,way,vs=int(sys.argv[1]),sys.argv[2],sys.argv[3:]
for n in os.environ['NETS'].split():
    for v in vs:
        c=v.split(':')[0]; out=[]; tried=[]
        for r in range(1,runs+1):
            t0=at=None; ch=''; k=0
            try: lines=open(f'logs/na-{way}-{n}-{c}-{r}.log')
            except OSError: out.append(None); tried.append(('no log',0)); continue
            for l in lines:
                m=re.match(r'time=(\S+) level=\S+ msg="?([^"]*)"?(.*)',l)
                if not m: continue
                t=datetime.datetime.fromisoformat(m[1].replace('Z','+00:00')).timestamp()
                if 'trying a chain' in m[2]:
                    t0=t0 or t; k+=at is None
                if m[2].startswith('connected') and t0 and at is None:
                    x=re.search(r'chain="relay > ([^ ]+)',m[3]); at,ch=t-t0,x[1] if x else '?'
            out.append(at); tried.append((ch,k))
        good=[x for x in out if x is not None]
        print(f'{way:16s} {n:14s} {c:13s}', ' '.join('%5.1f'%x if x is not None else '    —' for x in out), ' mid %.1f'%statistics.median(good) if good else '', '|', ', '.join(sorted({f'{a} after {b}' for a,b in tried})))
PY
