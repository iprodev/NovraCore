#!/usr/bin/env python3
"""stretch.py TAG [FROM TO]: for each second the messages' waits, what each session got through, and its connections."""
import json,re,sys
from pathlib import Path
D=Path(__import__('os').environ.get('LAB','.')); tag=sys.argv[1]; lo,hi=(float(x) for x in (sys.argv[2:4] or (0,999)))
def secs(s): h,m,x=s.split(':'); return int(h)*3600+int(m)*60+float(x)
log=(D/f'logs/{tag}.log').read_text()
t0=secs(re.search(r'time=\S+T(\S+)Z level=INFO msg=connected',log)[1])
x=json.loads((D/f'trace/{tag}.asked').read_text().strip().split('\n')[-1])
def parse(p):
    out={}
    for l in p.read_text().split('\n'):
        if ' |' not in l: continue
        head,_,ways=l.partition(' |'); t=secs(head.split()[0])-t0
        h=dict(zip(*[iter(head.split()[1:])]*2)); ws=[]
        for w in ways.split(';'):
            w=w.rstrip()
            if not w.strip(): continue
            m=re.match(r' ([* ])(\S+) (.*)',w); f=m[3].split(); d=dict(zip(*[iter(f)]*2)); d['prim']=m[1]=='*'; d['id']=m[2]; ws.append(d)
        out.setdefault(int(t),[]).append((t,h,ws))
    return out
S=[parse(p) for p in sorted((D/'trace').glob(tag+'.[0-9]'))]; C=[parse(p) for p in sorted((D/'trace').glob(tag+'.client.[0-9]'))]
events=[]
for f,who in ((f'logs/{tag}-srv.log','srv'),(f'logs/{tag}.log','cli')):
    for l in (D/f).read_text().split('\n'):
        m=re.match(r'time=\S+T(\S+)Z level=\w+ msg=("[^"]*"|\S+)(.*)',l)
        if m and re.search('way|TRACE|session|connection',m[2]) and 'socks' not in m[2]: events.append((secs(m[1])-t0,who,m[2],m[3]))
def put(sec): # bytes put on each way by the end of the second
    return {w['id']:int(w['put']) for w in sec[-1][2]}
prev=[{} for _ in S]; prevC=[{} for _ in C]
for t in sorted({k for s in S for k in s}):
    ms=[w for at,w in zip(x['sent'],x['waits']) if t<=at<t+1]; line=''
    for e in events:
        if lo<=t<=hi and t<=e[0]<t+1: print(f'      {e[0]:7.2f} {e[1]} {e[2]} {e[3][:230]}')
    for name,L,P in (('S',S,prev),('C',C,prevC)):
        for i,s in enumerate(L):
            if t not in s: continue
            now=put(s[t]); g={k:(now[k]-P[i].get(k,0))/1000 for k in now}; P[i]=now
            _,h,ws=s[t][-1]; line+=f" |{name}{i}"
            if name=='S': line+=f" out{int(h['next-has'])/1000:5.1f} q{h['queue']}"
            for w in ws:
                line+=f" {'*' if w['prim'] else ' '}{w['id'][-4:]}{'!' if w['stalled']=='true' else ' '}+{g[w['id']]:4.1f} "
                if name=='S' or w['prim']: line+=f"u{int(w['under'])/1000:4.1f} {float(w['quick'])/1000:4.1f}K tk{float(w['took']):4.2f} q{float(w['q']):4.2f} p{float(w['path']):4.2f} rtt{float(w['rtt']):4.2f}/{float(w['min']):4.2f} h{float(w['heard']):3.1f}"
    if lo<=t<=hi: print(f"{t:4d} {' '.join(f'{w:5.2f}' for w in ms):12}{line}")
