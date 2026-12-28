#!/usr/bin/env python3
"""quic-user.py TIMES [REGEX]: the way over QUIC over many ports (hop) as a user has it, messages and pages, on networks that stop each port
and on others. VARS, PAR and LAB as in quic.py; user.jsonl."""
import json, os, re, shutil, subprocess, sys, threading, time
from pathlib import Path
D=Path(os.environ.get('LAB','.')).resolve(); OUT=D/'user.jsonl'; TIMES=int(sys.argv[1]); ONLY=re.compile(sys.argv[2]) if len(sys.argv)>2 else None
hard='-rtt 140ms -down 12 -up 3 -loss 0.2 '
LINES={'c40':(hard+'-rule count -count 40-56',60,'m'),'c26':(hard+'-rule count -count 26-36',60,'m'),'c16':(hard+'-rule count -count 16-24',60,'m'),'c110':(hard+'-rule count -count 110-130',60,'m'),
 'far':('-rtt 250ms -down 12 -up 3 -loss 3 -rule count -count 40-56',60,'m'),'tim':(hard+'-rule time -till 1.4s-2.5s',60,'m'),'ok':(hard,60,'m'),'st':(hard+'-stands 30s/4s',65,'m')}
KINDS=os.environ.get('KINDS','hop').split(); VARS=os.environ.get('VARS','now bbr').split()
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['kind'],j['line'],j['dir'],j['variant'],j['run']))
jobs=[(k,l,d,v,i) for i in range(1,TIMES+1) for l,(f,s,ds) in LINES.items() for d in ds for k in KINDS for v in VARS if (not ONLY or ONLY.search(f'{k}:{l}:{d}:{v}')) and (k,l,d,v,i) not in done]
lock=threading.Lock(); print(len(jobs),'runs',flush=True); t0=time.time()
def one(job):
    k,l,d,v,i=job; flags,secs,_=LINES[l]; n=f'{k}-{l}-{d}-{v}-{i}'; w=D/'work'/n; shutil.rmtree(w,ignore_errors=True); w.mkdir(parents=True)
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{v}'),'-server',str(D/f'bin/server-{v}'),'-kinds',k,'-name',n,'-for',f'{secs}s','-cpu','-events','-wait','60s','-results',str(w/'r.json'),
         '-keep',str(D/f'logs/{n}.log'),'-keep-server',str(D/f'logs/{n}-srv.log'),*flags.split()]+({'d':['-download','1000'],'u':['-upload','1000'],'m':[]}[d])
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=secs+200); s=r.stdout+r.stderr
    j=dict(kind=k,line=l,dir=d,variant=v,run=i)
    if m:=re.search(r'(\d+) KB in\s+([\d.]+) s =\s+([\d.]+) KB/s,\s+([\d.]+) % of the line.*longest gap\s+([\d.]+) s',s): j.update(rate=float(m[3]),gap=float(m[5]))
    if m:=re.search(r'the client ([\d.]+) s, the server ([\d.]+) s in ([\d.]+) s',s): j.update(cpu_client=float(m[1]),cpu_server=float(m[2]))
    if (w/'r.json').exists() and (t:=(w/'r.json').read_text().strip()):
        x=json.loads(t.split('\n')[-1]); waits,sent=x['waits'],x['sent']
        j.update(share=round(100*sum(0<=a<=3 for a in waits)/max(len(waits),1),1),mid=round(sorted(a if a>=0 else 3600 for a in waits)[len(waits)//2],2) if waits else None,connected=x.get('connected'),
          pages=len(x['pages']),page=round(sorted(x['pages'])[len(x['pages'])//2],2) if x['pages'] else None,stopped=x.get('stopped'),conns=x.get('conns'),packets=x.get('packets'))
    if 'share' not in j and 'rate' not in j: j['said']=s[-600:]
    with lock:
        with OUT.open('a') as f: f.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:6.0f} {n:26} rate {j.get('rate','-')} share {j.get('share','-')} mid {j.get('mid','-')} page {j.get('page','-')} x{j.get('pages','-')} stopped {j.get('stopped','-')}/{j.get('conns','-')} cpu {j.get('cpu_client','-')}/{j.get('cpu_server','-')}",flush=True)
    shutil.rmtree(w,ignore_errors=True)
def work():
    while True:
        with lock:
            if not jobs: return
            job=jobs.pop(0)
        try: one(job)
        except Exception as e: print('FAILED',job,str(e)[:200],flush=True)
w=[threading.Thread(target=work) for _ in range(int(os.environ.get('PAR','3')))]
for t in w: t.start(); time.sleep(3)
for t in w: t.join()
print('done')
