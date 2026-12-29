#!/usr/bin/env python3
"""cut.py BUILD TIMES [REGEX] [PARALLEL]: every connection there is is stopped for good 20 s into a download: how soon that is found, and the download goes on. LINE-WAY."""
import json,os,re,subprocess,sys,threading,time
from pathlib import Path
D=Path('.'); OUT=D/'cut.jsonl'
BUILD,TIMES=sys.argv[1],int(sys.argv[2]); MORE=sys.argv[2].startswith("+"); ONLY=re.compile(sys.argv[3] if len(sys.argv)>3 else '.*'); PAR=int(sys.argv[4]) if len(sys.argv)>4 else 6
CL,_,SV=BUILD.partition(':')[0].partition('+'); SV=SV or CL
L={'eight':'-rtt 140ms -down 8 -up 2 -loss 0.5','thin':'-rtt 230ms -down 0.32 -up 0.32 -loss 2'}
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['case'],j['build'],j['run']))
jobs=[(f'{l}-{w}',i) for i in range(1,TIMES+1) for l in L for w in ('scrambled','quic','cdn','ssh') if ONLY.fullmatch(f'{l}-{w}') and (f'{l}-{w}',BUILD,i) not in done]
ALL=[(f'{l}-{w}',i) for i in range(1,2) for l in L for w in ('scrambled','quic','cdn','ssh') if ONLY.fullmatch(f'{l}-{w}')]
if MORE: # +N: so many runs more of each case than there are
    had={}
    for (c,b,r) in done:
        if b==BUILD: had[c]=max(had.get(c,0),r)
    names=list(dict.fromkeys(c for c,_ in ALL)); jobs=[(c,had.get(c,0)+k) for k in range(1,TIMES+1) for c in names]
lock=threading.Lock(); t0=time.time(); print(len(jobs),'runs',flush=True)
def one(c,i):
    line,w=c.split('-'); tag=f'C-{c}-{BUILD.replace(":","_").replace("+","_")}-{i}'
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{CL}'),'-server',str(D/f'bin/server-{SV}'),'-kinds',w,'-name',tag,'-for','50s','-wait','90s','-download','1000','-streams','2','-rule','cut','-cut-at','25s','-keep',str(D/f'logs/{tag}.log'),'-keep-server',str(D/f'logs/{tag}-srv.log'),*L[line].split()]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=300); s=r.stdout+r.stderr; j=dict(case=c,build=BUILD,run=i)
    m=re.search(r'found (-?[\d.]+) s after the cut, went on (-?[\d.]+) s after',s); k=re.search(r'=\s+([\d.]+) KB/s,',s)
    if m: j.update(found=float(m[1]),back=float(m[2]))
    if k: j['rate']=float(k[1])
    if not m: j['said']=s[-400:]
    with lock:
        with OUT.open('a') as g: g.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:5.0f} {tag:28} found {j.get('found','-')} back {j.get('back','-')} rate {j.get('rate','-')} {j.get('said','')[-200:]}",flush=True)
def work():
    while True:
        with lock:
            if not jobs: return
            job=jobs.pop(0)
        try: one(*job)
        except Exception as e: print('FAILED',job,str(e)[:200],flush=True)
w=[threading.Thread(target=work) for _ in range(PAR)]
for t in w: t.start(); time.sleep(1)
for t in w: t.join()
from statistics import median
by={}
for l in OUT.open():
    j=json.loads(l)
    if 'back' in j: by.setdefault((j['case'],j['build']),[]).append(j)
for k,v in sorted(by.items()): print(f"{k[0]:16} {k[1]:8} n {len(v)} found {median(x['found'] for x in v):5.2f} back {median(x['back'] for x in v):5.2f} ({min(x['back'] for x in v)}-{max(x['back'] for x in v)}) rate {median(x['rate'] for x in v):6.1f}")
