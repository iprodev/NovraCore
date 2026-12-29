#!/usr/bin/env python3
"""longsum.py [CASES] [JSONL]: messages in time over long runs, by windows of 30 s, for each build."""
import json,sys,re,collections
only=re.compile(sys.argv[1] if len(sys.argv)>1 else '.*'); f=sys.argv[2] if len(sys.argv)>2 else 'long.jsonl'
G=collections.OrderedDict()
for l in open(f):
    r=json.loads(l)
    if r.get('msg') is not None and only.search(r['case']): G.setdefault(r['build'],[]).append(r)
for b,v in G.items():
    w=[x for r in v for x in r['windows']]; m=sorted(r['msg'] for r in v); a=lambda k:sum(r[k] for r in v if r.get(k) is not None)/len(v)
    n=len(w); c=lambda k:100*sum(x<k for x in w)/n
    print(f"{b:9} {len(v):3} runs, {n:4} half minutes: in time {sum(w)/n:6.2f} %; half minutes under 95 %: {c(95):4.1f} %, under 80: {c(80):4.2f} %, under 50: {c(50):4.2f} % | runs' least {m[:5]} | mid {a('msg_mid'):.2f} 95 % {a('msg95'):.2f} | names {a('names'):.1f} | TLS {a('tls'):.1f} | down {a('down'):.1f}")
