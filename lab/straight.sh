#!/bin/bash
# straight.sh RUNS KIND...: how soon each form alone connects straight to the server (tls, or web for XHTTP), over a healthy line and
# past each filter that stops its name, by a reset and by a page.
runs=$1; shift
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
declare -A N=([tls]=lab.test [web]=web.lab.test)
for k in "$@"; do for r in $(seq $runs); do for f in ${FORMS:-whole decoy oob split disorder records pieces sni}; do
 run() { echo "bin/netlab-new -client bin/${CLIENT:-client-tls} -server bin/${SERVER:-server-tls} -kinds $k -forms $f $2 -loss 0 -rtt ${RTT:-140ms} -for 1s -wait ${WAIT:-8s} -name '$k|$1|$f' $EXTRA"; }
 run "none -" ""
 for ans in ${ANS:-reset page}; do for reads in ${READS:-first packet record all}; do
  how="-reads $reads"; [ $reads = all ] && how=""
  run "$reads $ans" "-resets ${N[$k]} $how -answers $ans"
 done; done
done; done; done | xargs -d '\n' -P ${P:-6} -I{} timeout 60 bash -c '{} 2>&1 | grep -E "connected in"' | sed -E 's/ +messages.*connected in ([0-9.]+) s.*/|\1/; s/ +not connected in.*/|no/' | python3 -c "
import sys,collections
d=collections.defaultdict(list); forms=[]; rows=[]
for l in sys.stdin:
    p=[x.strip() for x in l.strip().split('|')]
    if len(p)!=4: print(l.strip()[:150]); continue
    k,w,f,v=p; d[k,w,f].append(v)
order='${FORMS:-whole decoy oob split disorder records pieces sni}'.split()
print('%-24s'%'', *('%11s'%f for f in order))
for k,w in sorted({(k,w) for k,w,f in d}):
    def cell(f):
        v=d.get((k,w,f),[])
        if not v: return '?'
        n=[float(x) for x in v if x!='no']
        if not n: return '-'
        s='%.2f'%min(n) if min(n)==max(n) else '%.2f-%.2f'%(min(n),max(n))
        return s+('' if len(n)==len(v) else ' (%d/%d)'%(len(n),len(v)))
    print('%-24s'%(k+' '+w), *('%11s'%cell(f) for f in order))
"
