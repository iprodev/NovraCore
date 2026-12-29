#!/usr/bin/env python3
"""long.py BUILD TIMES [REGEX] [PARALLEL]: as beside.py, over five minutes: WAY-DOWNLOADS-long over two lanes, WAY-DOWNLOADS-onelong over one. The
messages are counted by half minutes too, for what goes wrong now and then does not show in the mean of a short run. A build with trace.patch in it writes
what each connection stood at ten times a second to trace/, kept of the runs under KEEP % in time (95), for episodes.py, stretch.py and raw.py."""
import json, os, re, shutil, subprocess, sys, threading, time
from pathlib import Path
D=Path(os.environ.get('LAB','.')); OUT=D/os.environ.get('OUT','long.jsonl')
BUILD,TIMES=sys.argv[1],int(sys.argv[2]); ONLY=re.compile(sys.argv[3] if len(sys.argv)>3 else '.*'); PAR=int(sys.argv[4]) if len(sys.argv)>4 else 6
CL,_,SV=BUILD.partition(':')[0].partition('+'); SV=SV or CL
LINE='-rtt 230ms -down 0.32 -up 0.32 -loss 2'; SECS=100
C={}
for w in ('ssh','scrambled','quic','cdn'):
    for n in (1,3,8):
        base=f'{LINE} -kinds {w} -tun -names-every 1s -tls-every 5s -download 1000 -streams {n}'
        C[f'{w}-{n}']=(base+' -lanes 1',SECS,0); C[f'{w}-{n}-up']=(base+' -lanes 1 -upload 1000',SECS,0)
        C[f'{w}-{n}-two']=(base+' -lanes 2 -upload-at 75s',165,75)
        C[f'{w}-{n}-long']=(base+' -lanes 2 -upload-at 75s',375,75); C[f'{w}-{n}-onelong']=(base+' -lanes 1 -upload-at 15s',315,15)
    b=f'{LINE} -kinds {w} -download 1000 -streams 1 -lanes 1'; C[f'{w}-1-bare']=(b,SECS,0); C[f'{w}-1-up-bare']=(b+' -upload 1000',SECS,0)
    C[f'{w}-0-up']=(f'{LINE} -kinds {w} -tun -names-every 1s -tls-every 5s -upload 1000 -lanes 1',SECS,0)
T=D/'trace'; T.mkdir(exist_ok=True)
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['case'],j['build'],j['run']))
jobs=[(c,i) for i in range(1,TIMES+1) for c in C if ONLY.fullmatch(c) and (c,BUILD,i) not in done]
lock=threading.Lock(); t0=time.time(); print(len(jobs),'runs',flush=True)
def q(v,p):
    v=sorted(999 if x<0 else x for x in v); return round(v[min(int(len(v)*p),len(v)-1)],2) if v else None
def one(c,i):
    tag=f'{c}-{BUILD.replace(":","_")}-{i}'; w=D/'work'/tag; shutil.rmtree(w,ignore_errors=True); w.mkdir(parents=True); flags,secs,skip=C[c]
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{CL}'),'-server',str(D/f'bin/server-{SV}'),'-name',tag,'-for',f'{secs}s','-wait','120s','-cpu','-keep',str(D/f'logs/{tag}.log'),'-keep-server',str(D/f'logs/{tag}-srv.log'),'-results',str(w/'r.json'),*flags.split()]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=secs+300,env={**os.environ,'NOVRA_TRACE':str(T/tag)}); s=r.stdout+r.stderr
    j=dict(case=c,build=BUILD,run=i); f=w/'r.json.asked'
    if f.exists():
        (T/(tag+'.asked')).write_text(f.read_text()); x=json.loads(f.read_text().strip().split('\n')[-1]); a=lambda at,v:[y for t,y in zip(at or [],v or []) if t>=skip+3]
        m,n,t=a(x['sent'],x['waits']),a(x['names_at'],x['names']),a(x['tls_at'],x['tls'])
        W=[[y for t,y in zip(x['sent'],x['waits']) if skip+3+30*k<=t<skip+33+30*k] for k in range((secs-skip-5)//30)]
        j['windows']=[round(100*len([y for y in v if 0<=y<=3])/len(v)) for v in W if len(v)>40]
        share=lambda v,k: round(100*len([y for y in v if 0<=y<=k])/max(len(v),1),1)
        j.update(msg=share(m,3),msg_mid=q(m,.5),msg95=q(m,.95),msgs=len(m),names=share(n,3),names_mid=q(n,.5),names95=q(n,.95),names_n=len(n),names_none=len([y for y in n if y<0]),tls=share(t,8),tls_mid=q(t,.5),tls95=q(t,.95),tls_n=len(t))
        for l in (w/'r.json.moves').read_text().strip().split('\n'):
            y=json.loads(l); j[y['Way']]=round(y['KBs'],1); j[y['Way']+'_gap']=round(y['Gap'],1)
            if y['Way']=='up' and '-0-' in c: j.update(down=0,down_gap=0,verdicts=y['verdicts'],lost=y['lost'],moves=y['moves'],again=y['again'])
            if y['Way']=='down': j.update(each=[round(k) for k in y.get('each') or []],verdicts=y['verdicts'],lost=y['lost'],moves=y['moves'],again=y['again'])
    elif 'bare' in c and (w/'r.json.moves').exists():
        for l in (w/'r.json.moves').read_text().strip().split('\n'):
            y=json.loads(l); j[y['Way']]=round(y['KBs'],1); j[y['Way']+'_gap']=round(y['Gap'],1)
            if y['Way']=='down': j.update(verdicts=y['verdicts'],lost=y['lost'],moves=y['moves'],again=y['again'])
        if z:=re.search(r'messages (\d+): +([\d.]+) % within 3 s, mid ([\d.]+) s, 95 % ([-\d.]+) s',s): j.update(msgs=int(z[1]),msg=float(z[2]),msg_mid=float(z[3]),msg95=float(z[4]) if float(z[4])>=0 else 999)
    else: j['said']=s[-700:]
    if z:=re.search(r'the client ([\d.]+) s, the server ([\d.]+) s in ([\d.]+) s',s): j.update(cpu_client=float(z[1]),cpu_server=float(z[2]))
    with lock:
        with OUT.open('a') as f: f.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:6.0f} {tag:26} messages {j.get('msg')} % <3 s, mid {j.get('msg_mid')}, 95 % {j.get('msg95')} | names {j.get('names')} %, mid {j.get('names_mid')}, 95 % {j.get('names95')}, none {j.get('names_none')}/{j.get('names_n')} | TLS {j.get('tls')} % <8 s, mid {j.get('tls_mid')}, 95 % {j.get('tls95')} | down {j.get('down')} up {j.get('up','-')} KB/s gap {j.get('down_gap')} each {j.get('each')} | {j.get('verdicts')}/{j.get('lost')}/{j.get('moves')}/{j.get('again')}"+(' '+j['said'][-300:] if 'said' in j else ''),flush=True)
    shutil.rmtree(w,ignore_errors=True)
    if (j.get('msg') or 0)>=float(os.environ.get('KEEP','95')) and i>2:
        for g in T.glob(tag+'.*'): g.unlink()
def work():
    while True:
        with lock:
            if not jobs: return
            job=jobs.pop(0)
        try: one(*job)
        except Exception as e: print('FAILED',job,str(e)[:300],flush=True)
w=[threading.Thread(target=work) for _ in range(PAR)]
for t in w: t.start(); time.sleep(1.5)
for t in w: t.join()
print('done',flush=True)
