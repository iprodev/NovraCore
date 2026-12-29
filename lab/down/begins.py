#!/usr/bin/env python3
"""begins.py BUILD...: how long messages take in the first seconds after the downloads begin."""
import json,re,collections,sys
from pathlib import Path
D=Path(__import__('os').environ.get('LAB','.'))
for b in sys.argv[1:]:
    G=collections.defaultdict(lambda: collections.defaultdict(list))
    for f in D.glob(f'trace/*-long-{b}-*.asked'):
        c=re.match(r'(\w+)-(\d)-',f.name)
        x=json.loads(f.read_text().strip().split('\n')[-1])
        for t,w in zip(x['sent'],x['waits']):
            if 75<=t<95: G[c[2]][int(t)].append(w if w>=0 else 99)
    for n in sorted(G):
        print(f"{b:6} {n} downloads: middle",' '.join(f"{sorted(v)[len(v)//2]:.1f}" for t,v in sorted(G[n].items())), '| late %:',' '.join(f"{100*sum(w>3 for w in v)/len(v):.0f}" for t,v in sorted(G[n].items())))
