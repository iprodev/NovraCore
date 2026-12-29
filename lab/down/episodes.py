#!/usr/bin/env python3
"""episodes.py BUILD [CASES]: the stretches in which messages were late (over 3 s), from the traces: how long each, and what the session's own connection stood at at the server."""
import json,re,sys,collections
from pathlib import Path
D=Path(__import__('os').environ.get('LAB','.')); b=sys.argv[1]; only=re.compile(sys.argv[2] if len(sys.argv)>2 else '.*'); show='-v' in sys.argv
def secs(s): h,m,x=s.split(':'); return int(h)*3600+int(m)*60+float(x)
tot=collections.Counter(); n=0; allm=0
for f in sorted((D/'trace').glob(f'*-{b}-*.asked')):
    tag=f.name[:-6]
    if not only.search(tag): continue
    log=(D/f'logs/{tag}.log').read_text(); t0=secs(re.search(r'time=\S+T(\S+)Z level=INFO msg=connected',log)[1])
    x=json.loads(f.read_text().strip().split('\n')[-1])
    M=[(t,w if w>=0 else 99) for t,w in zip(x['sent'],x['waits']) if 78<=t]
    M=[m for m in M if m[0]<M[-1][0]-8]; allm+=len(M); n+=1
    late=[(t,w) for t,w in M if w>3]
    if not late: continue
    S=[]
    for l in (D/f'trace/{tag}.1').read_text().split('\n'):
        if ' |' not in l: continue
        t=secs(l.split(' ',1)[0])-t0; ways=[]
        for m in re.finditer(r' ([* ])(\S+) stalled (\w+) leaving \w+ under (\d+) infl (\d+) room (\d+) quick (\d+) took ([\d.]+) q ([\d.]+) path ([\d.]+) least ([\d.]+) rtt ([\d.]+) min ([\d.]+) heard ([\d.]+) put (\d+)',l):
            ways.append(dict(prim=m[1]=='*',id=m[2],under=int(m[4]),infl=int(m[5]),quick=int(m[7]),took=float(m[8]),q=float(m[9]),path=float(m[10]),put=int(m[15])))
        S.append((t,ways))
    # stretches
    E=[]; 
    for t,w in late:
        if E and t-E[-1][1]<6: E[-1][1]=t; E[-1][2].append(w)
        else: E.append([t,t,[w]])
    for a,z,ws in E:
        near=[(t,w) for t,w in S if a-3<=t<=z+5]
        prim=[(t,[y for y in w if y['prim']][0]) for t,w in near if any(y['prim'] for y in w)]
        ids=[p['id'] for _,p in prim]; flips=sum(i!=j for i,j in zip(ids,ids[1:]))
        path=max((p['path'] for _,p in prim),default=0); under=max((p['infl'] for _,p in prim),default=0)
        # what came through in the stretch
        puts={}
        for t,w in near:
            for y in w: puts.setdefault(y['id'],[y['put'],y['put']])[1]=y['put']
        rate=sum(q-p for p,q in puts.values())/max(near[-1][0]-near[0][0],1)/1000 if near else 0
        kind='moved' if flips else 'path' if path>.9 else 'thin' if rate<8 else 'much' if under>30000 else 'other'
        tot[kind]+=len(ws); tot['stretches '+kind]+=1
        if show: print(f"{tag:26} {a:6.1f}-{z:6.1f} late {len(ws):3} worst {max(ws):5.1f} | flips {flips} path {path:4.2f} most under way {under/1000:5.1f} KB, {rate:5.1f} KB/s | {kind}")
k=['moved','path','much','thin','other']
print(f"{b}: {n} runs, {allm} messages, late {100*sum(tot[x] for x in k)/allm:.2f} %: "+', '.join(f"{x} {100*tot[x]/allm:.2f} % in {tot['stretches '+x]}" for x in k))
