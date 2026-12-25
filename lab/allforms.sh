#!/bin/bash
# allforms.sh RUNS WAY CLIENT:SERVER...: how soon a client that knows nothing connects with all the forms that the server gives by itself,
# the server's own name (NAMES) being stopped by a filter, or by none. WAY is a kind (tls, web, cdn, xhttp) or one of -way's lists.
runs=$1 way=$2; shift 2
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
case $way in tls|web|cdn|xhttp) how="-kinds $way -forms all";; *) how="-way $way";; esac
for r in $(seq $runs); do for v in "$@"; do c=${v%%:*} s=${v##*:}
 run() { l=logs/af-$way-${1// /_}-$c-$r.log; rm -f $l; echo "bin/netlab-new -client bin/$c -server bin/$s $how $2 -loss 0 -rtt ${RTT:-140ms} -for 1s -wait ${WAIT:-40s} -name '$way|$1|$c' -keep $l $EXTRA"; }
 [ -n "$NONE" ] || run "none -" ""
 for ans in ${ANS:-reset page}; do for reads in ${READS:-first packet record all}; do
  h="-reads $reads"; [ $reads = all ] && h=""
  run "$reads $ans" "-resets ${NAMES:-lab.test,web.lab.test,cdn.lab.test} $h -answers $ans"
 done; done
done; done | xargs -d '\n' -P ${P:-5} -I{} timeout 100 bash -c '{} 2>&1 | grep -E "connected in"' | sed -E 's/ +messages.*connected in ([0-9.]+) s.*/|\1/; s/ +not connected in.*/|no/' | python3 -c "
import sys,collections
d=collections.defaultdict(list); cs=[]
for l in sys.stdin:
    p=[x.strip() for x in l.strip().split('|')]
    if len(p)!=4: print(l.strip()[:150]); continue
    k,w,f,v=p; d[k,w,f].append(v)
order=[v.split(':')[0] for v in sys.argv[1:]]
print('%-24s'%'', *('%22s'%f for f in order))
for k,w in sorted({(k,w) for k,w,f in d}):
    print('%-24s'%(k+' '+w), *('%22s'%' '.join(sorted(d.get((k,w,f),['?']))) for f in order))
" "$@"
