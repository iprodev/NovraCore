#!/bin/bash
# again.sh RUNS CLIENT:SERVER...: how soon a client connects where the network resets its name, a decoy going through: one that knows nothing, and the same
# one a second time, which knows the network. Over each way of KINDS (cdn xhttp tls), on a line of RTT and LOSS; and whether decoys were turned off.
runs=$1; shift
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
rtt=${RTT:-140ms} loss=${LOSS:-0}
for r in $(seq "$runs"); do for v in "$@"; do c=${v%%:*} s=${v##*:}; for k in ${KINDS:-cdn xhttp tls}; do
 l=logs/ag-$k-$rtt-$loss-$c-$r; rm -rf $l.home $l-1.txt $l-2.txt $l-1.log $l-2.log; mkdir -p $l.home
 one="bin/${NETLAB:-netlab-new} -client bin/$c -server bin/$s -kinds $k -forms ${FORMS:-whole,decoy} -resets lab.test,web.lab.test,cdn.lab.test -loss $loss -rtt $rtt -for 2s -wait ${WAIT:-60s} -home $PWD/$l.home/client -server-dir $PWD/$l.home/server $EXTRA"
 echo "$one -name '$k 1 $c' -keep $l-1.log > $l-1.txt 2>&1; $one -name '$k 2 $c' -keep $l-2.log > $l-2.txt 2>&1; rm -rf $l.home"
done; done; done | xargs -d '\n' -P "${P:-3}" -I{} timeout 180 bash -c '{}'
python3 - "$runs" "${KINDS:-cdn xhttp tls}" "$rtt" "$loss" "$@" <<'PY'
import re,sys,statistics
runs,kinds,rtt,loss,vs=int(sys.argv[1]),sys.argv[2].split(),sys.argv[3],sys.argv[4],sys.argv[5:]
q=lambda x,p: sorted(x)[int(p*(len(x)-1))] if x else float('nan')
for k in kinds:
    for n in (1,2):
        for v in vs:
            c=v.split(':')[0]; took=[]; no=off=arrived=0; syns=[]
            for r in range(1,runs+1):
                b=f'logs/ag-{k}-{rtt}-{loss}-{c}-{r}-{n}'
                try: txt=open(b+'.txt').read()
                except OSError: txt=''
                try: log=open(b+'.log').read()
                except OSError: log=''
                m=re.search(r'connected in ([0-9.]+) s',txt)
                if m: took.append(float(m[1]))
                else: no+=1
                m=re.search(r'(\d+) decoys arrived',txt); arrived+=int(m[1]) if m else 0
                off+=bool(re.search('no decoy goes on this network|no decoy goes to one address',log))
                m=re.search(r'measured by (\d+) first packets',txt); syns.append(int(m[1]) if m else 0)
            print(f'{rtt} {loss}% {k:6s}{["","first","second"][n]:7s}{c:13s} {runs} runs: not connected {no}; connected in {q(took,.5):.2f} s (90 % in {q(took,.9):.2f}, most {max(took,default=0):.2f}); decoys arrived {arrived}, turned off in {off}; first packets {statistics.median(syns):.0f}')
PY
