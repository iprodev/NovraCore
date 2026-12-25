#!/bin/bash
# subs.sh CLIENT RUNS LABEL [FLAGS]: a subscription's page fetched so often by a client that knows nothing.
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
R=$(grep -oE '"[0-9.]+/[0-9]+"' "${CORE:-../novracore}/internal/engine/cdnscan.go" | tr -d '"' | paste -sd,)
c=$1 n=$2 label=$3; shift 3
timeout 590 bin/netlab-new -client bin/$c -server bin/server-first -way cdn -subs $n -cdn-ranges "$R" -loss 0 -rtt 100ms -name "$label" "$@" 2>&1 | python3 -c "
import sys,re,statistics
v=[];bad=[]
for l in sys.stdin:
    m=re.search(r'#\d+ +([0-9.]+) s  (came|did not come[^;]*|[^;]*);',l)
    if not m: bad.append(l.strip()[:160]); continue
    (v if m[2]=='came' else bad).append(float(m[1]) if m[2]=='came' else m[1]+' s: '+m[2][:140])
print(f'{\"$c\":13s} {\"$label\":46s} came {len(v)} of {len(v)+len(bad)}'+(f': mid {statistics.median(v):.2f} s, {min(v):.2f} to {max(v):.2f}' if v else ''))
for b in bad[:2]: print('      ',b)
"
