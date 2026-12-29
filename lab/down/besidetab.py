#!/usr/bin/env python3
"""besidetab.py BUILD...: medians of the runs of each build, case by case."""
import json,sys,statistics as st,collections,os,re
R=collections.defaultdict(list)
for l in open('./runs.jsonl'):
    j=json.loads(l)
    if 'msg' in j: R[j['case'],j['build']].append(j)
B=sys.argv[1:]; only=re.compile(os.environ.get('ONLY','.*'))
cases=[]
for c,b in R:
    if b in B and c not in cases and only.fullmatch(c): cases.append(c)
cases.sort(key=lambda c:(c.split('-')[0],'two' in c,'up' in c,c))
m=lambda v:(st.median(v) if v else float('nan')); a=lambda v:(sum(v)/len(v) if v else float('nan'))
for c in cases:
    for b in B:
        v=R.get((c,b))
        if not v: continue
        g=lambda k:[x[k] for x in v if x.get(k) is not None]
        print(f"{c:16}{b:12} n{len(v):2} msg {a(g('msg')):5.1f} % mid {m(g('msg_mid')):5.2f} 95 {m(g('msg95')):6.2f} | names {a(g('names')):5.1f} % none {a(g('names_none')):4.1f} mid {m(g('names_mid')):5.2f} 95 {m(g('names95')):6.2f} | TLS {a(g('tls')):5.1f} % mid {m(g('tls_mid')):5.2f} 95 {m(g('tls95')):6.2f} | down {a(g('down')):5.1f} ({min(g('down')):.0f}-{max(g('down')):.0f}) up {a(g('up')):5.1f} gap {m(g('down_gap')):4.1f}")
