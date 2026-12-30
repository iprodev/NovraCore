#!/bin/bash
# onlydecoys.sh RUNS CLIENT:SERVER...: a network that resets the CDN's own name, 13 quiet routers away, on which TCP to the CDN is all there is, with a link that has whole, decoy and split: how soon it is connected, over what, and how far each server was found to be. READS: packet, all; KIND: cdn, xhttp.
runs=$1; shift; B=${LAB:-.}/bin
for r in $(seq $runs); do for kind in ${KIND:-cdn xhttp}; do for reads in ${READS:-packet all}; do for v in "$@"; do c=${v%%:*} s=${v##*:}; n=$kind-$reads-$c-$r
 rm -f logs/$n.log logs/$n.txt
 echo "$B/netlab -client $B/client-$c -server $B/server-$s -kinds $kind -forms ${FORMS:-whole,decoy,split} -resets cdn.lab.test $([ $reads = packet ] && echo -reads packet) -cdns 33 -hops 13 -says=false -dark server,cdn-udp -loss ${LOSS:-0} -rtt ${RTT:-100ms} -for ${FOR:-10s} -wait ${WAIT:-45s} -name '$n' -keep logs/$n.log $EXTRA > logs/$n.txt 2>&1"
done; done; done; done | xargs -d '\n' -P ${P:-4} -I{} timeout 200 bash -c '{}'
python3 - "$runs" "$@" <<'PY'
import re,sys,os,collections
runs,vs=int(sys.argv[1]),sys.argv[2:]
for kind in os.environ.get('KIND','cdn xhttp').split():
    for reads in os.environ.get('READS','packet all').split():
        for v in vs:
            c=v.split(':')[0]; took=[]; far=collections.Counter(); over=collections.Counter(); tcp=[]; msgs=[]
            for r in range(1,runs+1):
                n=f'{kind}-{reads}-{c}-{r}'
                txt=open(f'logs/{n}.txt').read() if os.path.exists(f'logs/{n}.txt') else ''
                log=open(f'logs/{n}.log').read() if os.path.exists(f'logs/{n}.log') else ''
                m=re.search(r'connected in ([0-9.]+) s',txt); took.append(float(m[1]) if m else None)
                for f in re.findall(r'routers=(\d+)',log): far[int(f)]+=1
                m=re.search(r'msg=connected .*?chain="relay > ([^ ]+)',log)
                if m: over[m[1]]+=1
            print(f"{kind:6} {reads:7} {c:8} connected {sum(t is not None for t in took)} of {runs}: {' '.join('%.1f'%t if t else '—' for t in took)}  over {dict(over)}  routers {dict(sorted(far.items()))}",flush=True)
PY
