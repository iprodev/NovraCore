#!/usr/bin/env python3
"""bare.py REGEX BUILD...: only what was carried and the messages"""
import json,re,sys
from collections import defaultdict
R=re.compile(sys.argv[1]); B=sys.argv[2:]; g=defaultdict(list)
for l in open('./runs.jsonl'):
    j=json.loads(l)
    if R.fullmatch(j['case']) and j['build'] in B: g[j['case'],j['build']].append(j)
m=lambda v:sum(v)/max(len(v),1)
for c in sorted({k[0] for k in g}):
    for b in B:
        v=g.get((c,b))
        if not v: continue
        d=[x.get('down') or 0 for x in v]; u=[x.get('up') or 0 for x in v]
        print(f"{c:22} {b:14} n {len(v)} down {m(d):5.1f} ({min(d):.0f}-{max(d):.0f}) up {m(u):5.1f} | msg {m([x.get('msg') or 0 for x in v]):5.1f} % mid {m([min(x.get('msg_mid') or 0,99) for x in v]):6.2f} 95 {m([min(x.get('msg95') or 0,99) for x in v]):6.2f} | gap {m([x.get('down_gap') or 0 for x in v]):4.1f} cpu {m([x.get('cpu_client') or 0 for x in v]):.1f}/{m([x.get('cpu_server') or 0 for x in v]):.1f}")
