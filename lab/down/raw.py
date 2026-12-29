#!/usr/bin/env python3
"""raw.py TAG FILE FROM TO: each tenth of a second of one session's trace."""
import re,sys
from pathlib import Path
D=Path(__import__('os').environ.get('LAB','.')); tag,which,lo,hi=sys.argv[1],sys.argv[2],float(sys.argv[3]),float(sys.argv[4])
def secs(s): h,m,x=s.split(':'); return int(h)*3600+int(m)*60+float(x)
t0=secs(re.search(r'time=\S+T(\S+)Z level=INFO msg=connected',(D/f'logs/{tag}.log').read_text())[1]); last={}
for l in (D/f'trace/{tag}.{which}').read_text().split('\n'):
    if ' |' not in l: continue
    head,_,ways=l.partition(' |'); t=secs(head.split()[0])-t0
    s=''
    for w in ways.split(';'):
        w=w.rstrip()
        if not w.strip(): continue
        m=re.match(r' ([* ])(\S+) (.*)',w); f=m[3].split(); d=dict(zip(*[iter(f)]*2)); put=int(d['put']); g=put-last.get(m[2],put); last[m[2]]=put
        if m[1]=='*' or g or len(sys.argv)>5: s+=f" {m[1]}{m[2][-4:]}{'!' if d['stalled']=='true' else ' '}+{g:6d} u{int(d['under']):6d} i{int(d['infl']):6d} room{int(d['room']):6d} {float(d['quick'])/1000:5.1f}K tk{d['took']} q{d['q']} p{d['path']} least{d['least']} h{d['heard']}"
    if lo<=t<=hi: h=dict(zip(*[iter(head.split()[1:])]*2)); print(f"{t:7.2f} out{h['next-has']:>6} wait{h['written-next']:>5} let{h['letting']:>5} q{h['queue']} rs{h['resend']}{s}")
