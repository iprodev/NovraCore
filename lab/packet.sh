#!/bin/bash
# [TAG=...] packet.sh RUNS CLIENT:SERVER...: a filter that looks for the name in each packet by itself, and cuts the connection with a reset or a page: whether a decoy
# goes through at once, with its first name, and none is taken for stopped. Over each way of KINDS (cdn xhttp tls), and to the CDN under a name whose first part is
# longer than its domain (long), the filter then looking for the domain alone.
runs=$1; shift
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
long=a-rather-long-name-for-one-part-of-it.lab.test
for r in $(seq "$runs"); do for v in "$@"; do c=${v%%:*} s=${v##*:}; for ans in reset page; do for k in ${KINDS:-cdn xhttp tls cdn-long xhttp-long}; do
 how="-resets lab.test,web.lab.test,cdn.lab.test"; [[ $k = *-long ]] && how="-resets lab.test -cdn-name $long"
 reads="-reads ${READS:-packet}"; [ "$READS" = all ] && reads=""
 l=logs/pa$TAG-$k-$ans-$c-$r; rm -f $l.log $l.txt
 echo "bin/${NETLAB:-netlab-new} -client bin/$c -server bin/$s -kinds ${k%-long} -forms ${FORMS:-whole,decoy} $how $reads -answers $ans -loss 0 -rtt ${RTT:-140ms} -for 1s -wait ${WAIT:-40s} -name '$k $ans $c' -keep $l.log $EXTRA > $l.txt 2>&1"
done; done; done; done | xargs -d '\n' -P "${P:-3}" -I{} timeout 100 bash -c '{}'
python3 - "$runs" "${KINDS:-cdn xhttp tls cdn-long xhttp-long}" "$@" <<'PY'
import os,re,sys,statistics
runs,kinds,vs=int(sys.argv[1]),sys.argv[2].split(),sys.argv[3:]
tag=os.environ.get('TAG','')
for k in kinds:
    for ans in ('reset','page'):
        for v in vs:
            c=v.split(':')[0]; took=[]; no=0; names={}; cut=0; bad=0; arrived=0
            for r in range(1,runs+1):
                txt=open(f'logs/pa{tag}-{k}-{ans}-{c}-{r}.txt').read()
                try: log=open(f'logs/pa{tag}-{k}-{ans}-{c}-{r}.log').read()
                except OSError: log=''
                m=re.search(r'connected in ([0-9.]+) s',txt)
                if m: took.append(float(m[1]))
                else: no+=1
                m=re.search(r'(\d+) cut',txt); cut+=int(m[1]) if m else 0
                m=re.search(r'(\d+) decoys arrived',txt); arrived+=int(m[1]) if m else 0
                w=re.findall(r'a decoy went ahead[^"]*" .*?name=(\S+)',log)
                names[w[0] if w else 'none']=names.get(w[0] if w else 'none',0)+1
                bad+=len(re.findall(r'a name (?:a decoy showed )?was stopped|the name was stopped|came to nothing behind a decoy',log))
            print(f'{k:11s}{ans:6s}{c:13s} {runs} runs: not connected {no}; connected in {statistics.median(took) if took else float("nan"):.2f} s (most {max(took,default=0):.2f}); connections cut {cut}; decoys arrived {arrived}; the first name that was answered {names}')
PY
