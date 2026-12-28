#!/usr/bin/env python3
"""each.py BUILD TIMES [REGEX] [PARALLEL]: a client of BUILD over the networks core v0.99.0 was measured by. BUILD is CLIENT+SERVER, or CLIENT+
where the server is of the same; else the server is "now", the release before. LAB names the folder that has bin/ (netlab, client-NAME, server-NAME),
mem/ (each-mem.sh) and logs/. What each run said goes to runs.jsonl there; one that is there is not made again."""
import json, os, re, shutil, subprocess, sys, threading, time
from pathlib import Path
D=Path(os.environ.get('LAB','.')).resolve(); OUT=D/'runs.jsonl'
FLAGS=sys.argv[1:2]==['--flags']  # each-mem.sh asks what a network is
BUILD,TIMES=('now',0) if FLAGS else (sys.argv[1],int(sys.argv[2])); CLIENT,SERVER=(BUILD.split('+')+['now'])[:2] if '+' in BUILD else (BUILD,'now'); SERVER=SERVER or CLIENT; ONLY=re.compile(sys.argv[3] if len(sys.argv)>3 else '.'); PAR=int(sys.argv[4]) if len(sys.argv)>4 else 3
base='-rtt 110ms -loss 0.3 -down 8 -up 1.5 -events -cpu -wait 120s'
itself='itself-udp+itself-tcp'; nodns='resolvers+resolvers-tcp+'+itself
tcp='-rule count -of tcp -count 111-171'; h3='-h3-till 1.4s-2.5s -h3-moved 0.85'
# name: flags, seconds, memory
N={
 'a':   (f'-dark server,cdn-udp {tcp} -shown 4/24-28 -shut {itself}',110,None),
 'a0':  (f'-dark server,cdn-udp {tcp} -shown 4/24-28 -shut {nodns}',110,None),
 'b':   (f'-dark server {tcp} {h3} -shut {itself}',110,'h3'),
 'c':   (f'-dark server {tcp} {h3} -stands 45s/4s -shut {itself}',110,'h3'),
 'd':   (f'-kinds h3-stun,h3-dns,h3 -h3-first stun,dns,whole {h3} -shut {nodns}',110,None),
 'e1':  (f'-dark server {h3} -pool 150/35/24 -shut {itself}',110,'h3'),
 'e2':  (f'-dark server,cdn-udp -pool 150/35/24 -shut {itself}',110,None),
 'f1':  (f'-dark server {h3} -dark-at cdn-udp@25s -rule count -of cdn-tcp -count 14-20 -shut {itself}',150,'h3held'),
 'f2':  (f'-dark server,cdn-tcp {h3} -dark-at cdn-udp@25s -shut {itself}',150,'h3held'),
 'g':   (f'-dark server -dark-at cdn-udp@30s,cdn-tcp@30s -shut {itself}',150,'h3held'),
 'h':   (f'-dark cdn-tcp,cdn-udp -dark-at server-udp@25s -rule count -of server-tcp -count 40-56 -spare ssh -shut {itself}',120,None),
 'i1':  (f'-dark server,cdn-tcp,cdn-udp -shut {itself}',30,None),
 'i2':  (f'-dark server,cdn-tcp,cdn-udp -spare ssh -shut {itself}',45,None),
 's1':  (f'-dark cdn-tcp,cdn-udp,server-udp -rule count -of server-tcp -count 111-171 -shut {itself}',90,None), # SSH and the others straight to the server
 's2':  (f'-dark cdn-tcp,cdn-udp,server-udp -rule count -of server-tcp -count 40-56 -shut {itself}',90,None),
 's3':  (f'-kinds ssh,true-dns -rule count -of server-tcp -count 111-171 -shut {itself}',90,None), # SSH alone
 'j1':  (f'-dark server,cdn-udp {tcp} -shut {itself}',110,None),
 'j2':  (f'-dark server,cdn-udp {tcp} -stands 30s/4s -shut {itself}',110,None),
 'j3':  (f'-dark server -shut {itself}',110,None),
 'j4':  ('',110,None),
 'j5':  ('-stands 30s/4s',110,None),
}
for n in ('a','a0','b','e2','f1','h','j1'):
    f,secs,mem=N[n]; N['k'+n]=(f,40,'now-'+n)
if FLAGS: print(N[sys.argv[2]][0]); sys.exit()
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['net'],j['build'],j['run']))
jobs=[(n,i) for i in range(1,TIMES+1) for n in N if ONLY.fullmatch(n) and (n,BUILD,i) not in done]
lock=threading.Lock(); t0=time.time(); print(len(jobs),'runs',flush=True)
def one(n,i):
    flags,secs,mem=N[n]; tag=f'{n}-{BUILD}-{i}'; w=D/'work'/tag; shutil.rmtree(w,ignore_errors=True); w.mkdir(parents=True)
    way=[] if '-kinds' in flags else ['-way','real-true-dns']
    if mem:
        shutil.copytree(D/'mem'/mem/'client',w/'client'); shutil.copytree(D/'mem'/mem/'server',w/'server')
        way+=['-home',str(w/'client'),'-server-dir',str(w/'server')]
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{CLIENT}'),'-server',str(D/f'bin/server-{SERVER}'),'-name',tag,'-for',f'{secs}s','-keep',str(D/f'logs/{tag}.log'),'-results',str(w/'r.json'),*way,*base.split(),*flags.split()]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=secs+300); s=r.stdout+r.stderr
    j=dict(net=n,build=BUILD,run=i,secs=secs)
    if (w/'r.json').exists():
        x=json.loads((w/'r.json').read_text().strip().split('\n')[-1]); waits,sent=x['waits'],x['sent']
        good=[a for a,v in zip(sent,waits) if 0<=v<=3]
        # The longest time without an answer: from when one last came to when the next did.
        came=sorted(a+v for a,v in zip(sent,waits) if v>=0); gap=at=0; last=0
        for c in came+[secs]:
            if c-last>gap: gap,at=c-last,last
            last=max(last,c)
        late=[v for a,v in zip(sent,waits) if a>=30]
        j.update(share=100*len(good)/max(len(sent),1),after30=100*sum(0<=v<=3 for v in late)/max(len(late),1),gap=round(gap,1),gap_at=round(at,1),connected=x['connected'],
          page=sorted(x['pages'])[len(x['pages'])//2] if x['pages'] else None,pages=len(x['pages']),notwhole=x['not_whole'],stopped=x['stopped'],conns=x['conns'],late=[(round(a,1),round(v,1)) for a,v in zip(sent,waits) if not 0<=v<=3])
    else: j['said']=s[-500:]
    j['events']=s
    with lock:
        with OUT.open('a') as f: f.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:6.0f} {tag:14} {j.get('share',-1):5.1f} % (from 30 s {j.get('after30',-1):5.1f}) gap {j.get('gap','-')} at {j.get('gap_at','-')} connected {j.get('connected',-1):.1f} page {j.get('page') or -1:.2f} x{j.get('pages','-')} stopped {j.get('stopped','-')}/{j.get('conns','-')}",flush=True)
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
