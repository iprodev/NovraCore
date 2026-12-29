#!/usr/bin/env python3
"""resolver.py BUILD TIMES [REGEX] [PARALLEL]: names by the tunnel device, asked over HTTPS of two resolvers through the tunnel. NAME-WAY."""
import json,os,re,shutil,subprocess,sys,threading,time
from pathlib import Path
D=Path('.'); OUT=D/'names.jsonl'
BUILD,TIMES=sys.argv[1],int(sys.argv[2]); MORE=sys.argv[2].startswith("+"); ONLY=re.compile(sys.argv[3] if len(sys.argv)>3 else '.*'); PAR=int(sys.argv[4]) if len(sys.argv)>4 else 6
CL,_,SV=BUILD.partition(':')[0].partition('+'); SV=SV or CL
SLOW='-rtt 230ms -down 0.32 -up 0.32 -loss 2'
L={'rtt25':('-rtt 2500ms -down 8 -up 8 -loss 0 -names-every 3s',80),'atonce':(SLOW+' -names-at-once 40 -download 1000 -streams 3 -lanes 1',60),
 'stands6':('-rtt 100ms -down 8 -up 2 -loss 0 -stands 30s/6s -names-every 1s',150),'healthy':('-rtt 60ms -down 20 -up 10 -loss 0 -names-every 5s',30),'healthy3':('-rtt 60ms -down 20 -up 10 -loss 0 -names-at-once 40',30)}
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
    line,w=c.split('-'); flags,secs=L[line]; tag=f'N-{c}-{BUILD.replace(":","_").replace("+","_")}-{i}'; d=D/'work'/tag; shutil.rmtree(d,ignore_errors=True); d.mkdir(parents=True)
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{CL}'),'-server',str(D/f'bin/server-{SV}'),'-kinds',w,'-name',tag,'-for',f'{secs}s','-wait','120s','-tun','-keep',str(D/f'logs/{tag}.log'),'-keep-server',str(D/f'logs/{tag}-srv.log'),'-results',str(d/'r.json'),*flags.split()]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=secs+300); s=r.stdout+r.stderr; j=dict(case=c,build=BUILD,run=i)
    f=d/'r.json.asked'
    if f.exists():
        x=json.loads(f.read_text().strip().split('\n')[-1]); v=x['names'] or []; at=x['names_at'] or []
        j.update(n=len(v),none=sum(y<0 for y in v),first=round(v[0],2) if v else None,first_at=round(at[0],2) if at else None,rest=round(max([y if y>=0 else 999 for y in v[1:]] or [0]),2),mid=round(sorted([y if y>=0 else 999 for y in v])[len(v)//2],2) if v else None,most=round(max([y if y>=0 else 999 for y in v] or [0]),2))
    else: j['said']=s[-500:]
    with lock:
        with OUT.open('a') as g: g.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:5.0f} {tag:30} {json.dumps({k:v for k,v in j.items() if k not in ('case','build','run')})[:300]}",flush=True)
def work():
    while True:
        with lock:
            if not jobs: return
            job=jobs.pop(0)
        try: one(*job)
        except Exception as e: print('FAILED',job,str(e)[:300],flush=True)
w=[threading.Thread(target=work) for _ in range(PAR)]
for t in w: t.start(); time.sleep(1)
for t in w: t.join()
print('done',flush=True)
