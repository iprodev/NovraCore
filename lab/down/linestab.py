#!/usr/bin/env python3
"""linestab.py BUILD...: the lines, medians; ONLY=regex"""
import json,os,re,sys,statistics as st
from collections import defaultdict
B=sys.argv[1:]; R=re.compile(os.environ.get('ONLY','.*')); g=defaultdict(list); order=[]
for l in open('./lines.jsonl'):
    j=json.loads(l)
    if R.fullmatch(j['case']) and j['build'] in B and 'rate' in j:
        g[j['case'],j['build']].append(j)
        if j['case'] not in order: order.append(j['case'])
md=lambda v,k:st.median([x.get(k) or 0 for x in v])
for c in sorted(order):
    base=None
    for b in B:
        v=g.get((c,b))
        if not v: continue
        r=md(v,'rate'); base=base or r
        print(f"{c:20} {b:10} n {len(v)} {r:7.0f} KB/s ({min(x['rate'] for x in v):.0f}-{max(x['rate'] for x in v):.0f}) {100*r/base:4.0f} % | msg mid {md(v,'mid'):5.2f} 95 {md(v,'p95'):5.2f} most {md(v,'most'):5.2f} | gap {md(v,'gap'):4.1f} | cpu {md(v,'cpu_client'):4.1f}/{md(v,'cpu_server'):4.1f} | moves {sum(x.get('moves',0) for x in v)} again {sum(x.get('again',0) for x in v)} lost {sum(x.get('lost',0) for x in v)} verdicts {sum(x.get('verdicts',0) for x in v)}")
