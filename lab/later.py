#!/usr/bin/env python3
"""later.py BUILD TIMES [REGEX] [PARALLEL]: a network that is well for 40 s, and then begins to stop each connection: through a CDN alone, and with
every way on; core v0.103.0 was measured by it. LAB as in cheap.py; later.jsonl."""
import json, os, re, shutil, subprocess, sys, threading, time, statistics as st
from pathlib import Path
D=Path(os.environ.get('LAB','.')).resolve(); OUT=D/'later.jsonl'
BUILD,TIMES=sys.argv[1],int(sys.argv[2]); ONLY=re.compile(sys.argv[3] if len(sys.argv)>3 else '.*'); PAR=int(sys.argv[4]) if len(sys.argv)>4 else 3
line='-rtt 110ms -loss 0.3 -down 8 -up 1.5'; AT,SECS=40,120
one_='-kinds cdn -forms whole -dark server,cdn-udp'; all_='-way real-true-dns -shut itself-udp+itself-tcp'
c=f'-rule-at {AT}s -rule count -of tcp -count '
N={'cdn27':f'{line} {one_} {c}27-68','cdn35':f'{line} {one_} {c}35-51','cdn120':f'{line} {one_} {c}111-171','cdnok':f'{line} {one_}',
   'all27':f'{line} {all_} -dark server,cdn-udp {c}27-68','all27s':f'{line} {all_} -dark server-udp,cdn-udp {c}27-68'}
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['net'],j['build'],j['run']))
jobs=[(n,i) for i in range(1,TIMES+1) for n in N if ONLY.fullmatch(n) and (n,BUILD,i) not in done]
lock=threading.Lock(); t0=time.time(); print(len(jobs),'runs',flush=True)
def one(n,i):
    tag=f'{n}-{BUILD}-{i}'; w=D/'work'/tag; shutil.rmtree(w,ignore_errors=True); w.mkdir(parents=True)
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{BUILD}'),'-server',str(D/f'bin/server-{BUILD}'),'-name',tag,'-for',f'{SECS}s','-keep',str(D/f'logs/{tag}.log'),'-results',str(w/'r.json'),'-events','-wait','120s','-chain','1800',*N[n].split()]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=SECS+300); s=r.stdout+r.stderr
    j=dict(net=n,build=BUILD,run=i)
    if (w/'r.json').exists():
        x=json.loads((w/'r.json').read_text().strip().split('\n')[-1]); sent,waits=x['sent'],x['waits']
        def share(a,b):
            q=[v for t,v in zip(sent,waits) if a<=t<b]; return round(100*len([v for v in q if 0<=v<=3])/max(len(q),1))
        j.update(before=share(0,AT),first=share(AT,AT+20),rest=share(AT+20,SECS),pages=[round(v,2) for v in x['pages']],notwhole=x['not_whole'],stopped=x['stopped'],conns=x['conns'],packets=x['packets'],kb=x['kb'],connected=x['connected'])
    else: j['said']=s[-500:]
    j['events']=s
    with lock:
        with OUT.open('a') as f: f.write(json.dumps(j)+'\n')
        p=j.get('pages') or []; k=len(p)//3
        print(f"{time.time()-t0:6.0f} {tag:14} answered within 3 s: before {j.get('before')} %, the first 20 s after {j.get('first')} %, then {j.get('rest')} % | {len(p)} pages, not whole {j.get('notwhole')} | KB {j.get('kb')} | stopped {j.get('stopped')}/{j.get('conns')}",flush=True)
    shutil.rmtree(w,ignore_errors=True)
def work():
    while True:
        with lock:
            if not jobs: return
            job=jobs.pop(0)
        try: one(*job)
        except Exception as e: print('FAILED',job,str(e)[:300],flush=True)
w=[threading.Thread(target=work) for _ in range(PAR)]
for t in w: t.start(); time.sleep(2)
for t in w: t.join()
print('done',flush=True)
