#!/usr/bin/env python3
"""quic.py TIMES [REGEX]: the way over QUIC (and over many ports, on networks that stop each) as core v0.102.0 was measured, a download
or an upload with messages beside it, over fifteen lines: VARS names the builds (client-NAME and server-NAME in bin/ of the folder LAB),
PAR how many runs at once. What each run said goes to runs.jsonl; one that is there is not made again."""
import json, os, re, subprocess, sys, threading, time
from pathlib import Path
D=Path(os.environ.get('LAB','.')).resolve(); OUT=D/'runs.jsonl'; TIMES=int(sys.argv[1]); ONLY=re.compile(sys.argv[2]) if len(sys.argv)>2 else None
clean='-rtt 100ms -down 20 -up 20 -loss {}'
LINES={ # name: flags, seconds, directions, variants
 'loss0':(clean.format(0),40,'du','now bbr'), 'loss1':(clean.format(1),40,'du','now bbr'), 'loss2':(clean.format(2),40,'du','now bbr'), 'loss3':(clean.format(3),40,'du','now bbr'),
 'far3':('-rtt 250ms -down 20 -up 20 -loss 3',45,'du','now bbr'),
 'up90':('-rtt 100ms -down 12 -up 0.72 -loss 0.2',45,'du','now bbr'),
 'noqueue':(clean.format(0)+' -backlog 5ms',40,'du','now bbr'),
 'stands':(clean.format(0)+' -stands 30s/4s',75,'du','now bbr'),
 'ports02':('-rtt 140ms -down 12 -up 3 -loss 0.2 -rule count -count 40-56',60,'du','now bbr'),
 'ports1':('-rtt 140ms -down 12 -up 3 -loss 1 -rule count -count 40-56',60,'du','now bbr'),
 'one02':('-rtt 140ms -down 12 -up 3 -loss 0.2 -rule count -count 40-56',60,'du','now bbr'),
 'move1':(clean.format(1),80,'d','now bbr'),
 'slow2':('-rtt 100ms -down 2 -up 2 -loss 0 -backlog 5ms',45,'du','now bbr'),
 'nat1':(clean.format(1)+' -nat 20s -seconds',45,'d','now bbr'),
 'both':(clean.format(0)+' -beside-down 1',50,'d','now bbr'),
}
VAR={v:(v,{}) for v in (os.environ.get('VARS') or 'now bbr').split()}
KIND=lambda line,v: 'hop' if line.startswith('ports') else 'quic'
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['line'],j['dir'],j['variant'],j['run']))
jobs=[(line,d,v,i) for i in range(1,TIMES+1) for line,(f,s,ds,vs) in LINES.items() for d in ds for v in (os.environ.get('VARS') or vs).split() if (not ONLY or ONLY.search(f'{line}-{d}-{v}')) and (line,d,v,i) not in done]
lock=threading.Lock(); print(len(jobs),'runs'); t0=time.time()
def one(job):
    line,d,v,i=job; flags,secs,_,_=LINES[line]; b,env=VAR[v]; n=f'{line}-{d}-{v}-{i}'
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{b}'),'-server',str(D/f'bin/server-{b}'),'-kinds',KIND(line,v),'-name',n,'-for',f'{secs}s','-cpu','-wait','60s','-keep',str(D/f'logs/{n}.log'),'-keep-server',str(D/f'logs/{n}-srv.log'),*flags.split(),'-download' if d=='d' else '-upload','1000']
    r=subprocess.run(cmd,capture_output=True,text=True,env={**os.environ,**env},timeout=secs+200); s=r.stdout+r.stderr
    j=dict(line=line,dir=d,variant=v,run=i)
    if m:=re.search(r'(\d+) KB in\s+([\d.]+) s =\s+([\d.]+) KB/s,\s+([\d.]+) % of the line.*longest gap\s+([\d.]+) s',s): j.update(kb=int(m[1]),secs=float(m[2]),rate=float(m[3]),share=float(m[4]),gap=float(m[5]))
    if m:=re.search(r'messages (\d+):\s+([\d.]+) % within 3 s, mid ([\d.]+) s, 95 % ([\d.]+) s, most ([\d.]+) s; verdicts (\d+), lost (\d+), moves (\d+), again (\d+)',s): j.update(messages=int(m[1]),within=float(m[2]),mid=float(m[3]),p95=float(m[4]),most=float(m[5]),verdicts=int(m[6]),lost=int(m[7]),again=int(m[9]))
    if m:=re.search(r'the client ([\d.]+) s, the server ([\d.]+) s in ([\d.]+) s',s): j.update(cpu_client=float(m[1]),cpu_server=float(m[2]),cpu_over=float(m[3]))
    if m:=re.search(r'filter: (\d+) connections, (\d+) stopped',s): j.update(conns=int(m[1]),stopped=int(m[2]))
    if m:=re.search(r'beside: ([\d.]+) KB/s over plain TCP',s): j['beside']=float(m[1])
    if m:=re.search(r'by the second from ([\d.]+) s after it connected, KB:([ \d]+)',s): j['from'],j['secs_kb']=float(m[1]),[int(x) for x in m[2].split()]
    if m:=re.search(r'connected in ([\d.]+) s',s): j['connected']=float(m[1])
    if 'rate' not in j: j['said']=s[-600:]
    with lock:
        with OUT.open('a') as f: f.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:7.0f} {n:24} {j.get('rate','-')} KB/s mid {j.get('mid','-')} p95 {j.get('p95','-')} stopped {j.get('stopped','-')} cpu {j.get('cpu_client','-')}/{j.get('cpu_server','-')}",flush=True)
def work():
    while True:
        with lock:
            if not jobs: return
            job=jobs.pop(0)
        try: one(job)
        except Exception as e: print('FAILED',job,str(e)[:200],flush=True)
w=[threading.Thread(target=work) for _ in range(int(os.environ.get('PAR','2')))]
for t in w: t.start(); time.sleep(3)
for t in w: t.join()
print('done')
