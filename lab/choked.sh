#!/bin/bash
# choked.sh RUNS WAY CLIENT:SERVER...: how soon a client that knows nothing is connected over a way that holds,
# where the network stops TCP after its first packets.
runs=$1 way=$2; shift 2
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
declare -A N=([packets]="-rule count -of cdn-tcp -count 42-90 -for 1s" [bytes]="-rule bytes -both -bytes 70000-80000 -for 1s" [down]="-rule bytes -bytes 70000-80000 -for 25s" [anytcp]="-rule count -of tcp -count 40-56 -for 1s"
 [servertcp]="-rule count -of server-tcp -count 42-90 -for 1s" [serverhello]="-rule count -of server-tcp -count 3 -for 1s" [serverdark]="-dark server -for 1s" [hellodark]="-rule count -of server-tcp -count 3 -dark cdn-udp,udp -for 1s")
export NETS="${NETS:-packets bytes anytcp}"
for r in $(seq $runs); do for v in "$@"; do c=${v%%:*} s=${v##*:}; for n in $NETS; do
 rm -f logs/ch-$way-$n-$c-$r.log
 echo "bin/netlab-new -client bin/$c -server bin/$s -way $way ${N[$n]} -loss ${LOSS:-0.2} -rtt ${RTT:-140ms} -wait 90s -name '$way $n $c' -keep logs/ch-$way-$n-$c-$r.log $EXTRA"
done; done; done | xargs -d '\n' -P ${P:-3} -I{} timeout 150 bash -c '{} >/dev/null 2>&1'
python3 - "$runs" "$way" "$@" <<'PY'
import re,sys,datetime,os,statistics
runs,way,vs=int(sys.argv[1]),sys.argv[2],sys.argv[3:]
for n in os.environ['NETS'].split():
    bad=('cdn','xhttp','tls','reality','ssh','scrambled') if n=='anytcp' else ('tls','reality','ssh','scrambled') if n in ('servertcp','serverhello','serverdark','hellodark') else ('cdn','xhttp')
    for v in vs:
        c=v.split(':')[0]; out=[]; tried=[]
        for r in range(1,runs+1):
            t0=at=None; ch=''; k=0
            try: lines=open(f'logs/ch-{way}-{n}-{c}-{r}.log')
            except OSError: out.append(None); tried.append(('no log',0)); continue
            for l in lines:
                m=re.match(r'time=(\S+) level=\S+ msg="?([^"]*)"?(.*)',l)
                if not m: continue
                t=datetime.datetime.fromisoformat(m[1].replace('Z','+00:00')).timestamp()
                if 'trying a chain' in m[2]:
                    t0=t0 or t; k+=at is None
                if (m[2].startswith('connected') or m[2].startswith('moved to another')) and t0 and at is None:
                    x=re.search(r'chain="relay > ([^ ]+)',m[3]); x=x[1] if x else '?'
                    if x.split(':')[0] not in bad or (x.split(':')[0]=='xhttp' and 'h3' in x): at,ch=t-t0,x
            out.append(at); tried.append((ch,k))
        good=[x for x in out if x is not None]
        print(f'{way:16s} {n:8s} {c:13s}', ' '.join('%5.1f'%x if x is not None else '    —' for x in out), ' mid %.1f'%statistics.median(good) if good else '', '|', ', '.join(sorted({f'{a} after {b}' for a,b in tried})))
PY
