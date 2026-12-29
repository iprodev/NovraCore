#!/usr/bin/env python3
"""mdtab.py NEW: the thin line's results in short, NEW beside today's version."""
import json,sys,statistics as st,collections
N=sys.argv[1]; R=collections.defaultdict(list)
for l in open('./runs.jsonl'):
    j=json.loads(l)
    if 'msg' in j: R[j['case'],j['build']].append(j)
a=lambda v:sum(v)/len(v) if v else float('nan')
g=lambda c,b,k:[x[k] for x in R[c,b] if x.get(k) is not None]
print('| | messages within 3 s, % | names, % | TLS within 8 s, % | slowest 95 %: message, name, TLS (s) | down, KB/s (before) | up, KB/s (before) |'); print('|---|---|---|---|---|---|---|')
for tail in ('','-two','-up'):
    for w in ('ssh','scrambled','quic','cdn'):
        for n in (1,3,8):
            c=f'{w}-{n}{tail}'
            if not R[c,N]: continue
            up=f"{a(g(c,N,'up')):.1f} ({a(g(c,'now','up')):.1f})" if tail=='-up' else ''
            print(f"| {c} n{len(R[c,N])} | {a(g(c,N,'msg')):.1f} | {a(g(c,N,'names')):.1f} | {a(g(c,N,'tls')):.1f} | {st.median(g(c,N,'msg95')):.1f}, {st.median(g(c,N,'names95')):.1f}, {st.median(g(c,N,'tls95')):.1f} | {a(g(c,N,'down')):.1f} ({a(g(c,'now','down')):.1f}) {100*a(g(c,N,'down'))/a(g(c,'now','down')) if g(c,'now','down') else 0:.0f} % | {up} |")
for w in ('ssh','scrambled','quic','cdn'):
    for c in (f'{w}-1-bare',f'{w}-1-up-bare',f'{w}-0-up'):
        if R[c,N]: print(c,'n',len(R[c,N]),'msg %.1f'%a(g(c,N,'msg')),'95 %.2f'%st.median(g(c,N,'msg95')),'down',' '.join(f"{a(g(c,b,'down')):.1f}" for b in (N,'now')),'up',' '.join(f"{a(g(c,b,'up')):.1f}" for b in (N,'now')))
