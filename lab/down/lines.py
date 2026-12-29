#!/usr/bin/env python3
"""lines.py BUILD TIMES [REGEX] [PARALLEL]: a download or an upload (d, u) over the lines of quic.py and one of 60 Mbit, a message each half second beside. A case is LINE-d|u-WAY."""
import json,os,re,shutil,subprocess,sys,threading,time
from pathlib import Path
D=Path('.'); OUT=D/'lines.jsonl'
BUILD,TIMES=sys.argv[1],int(sys.argv[2]); MORE=sys.argv[2].startswith("+"); ONLY=re.compile(sys.argv[3] if len(sys.argv)>3 else '.*'); PAR=int(sys.argv[4]) if len(sys.argv)>4 else 2
CL,_,SV=BUILD.partition(':')[0].partition('+'); SV=SV or CL
clean='-rtt 100ms -down 20 -up 20 -loss {}'
L={'loss0':(clean.format(0),40),'loss1':(clean.format(1),40),'loss2':(clean.format(2),40),'loss3':(clean.format(3),40),'far3':('-rtt 250ms -down 20 -up 20 -loss 3',45),
 'up90':('-rtt 100ms -down 12 -up 0.72 -loss 0.2',45),'noqueue':(clean.format(0)+' -backlog 5ms',40),'stands':(clean.format(0)+' -stands 30s/4s',75),
 'ports02':('-rtt 140ms -down 12 -up 3 -loss 0.2 -rule count -count 40-56',60),'ports1':('-rtt 140ms -down 12 -up 3 -loss 1 -rule count -count 40-56',60),'one02':('-rtt 140ms -down 12 -up 3 -loss 0.2 -rule count -count 40-56',60),
 'ports44':('-rtt 140ms -down 12 -up 3 -loss 0.2 -rule count -count 44-44',60),'ports57':('-rtt 140ms -down 12 -up 3 -loss 0.2 -rule count -count 57-57',60),
 'move1':(clean.format(1),80),'slow2':('-rtt 100ms -down 2 -up 2 -loss 0 -backlog 5ms',45),'nat1':(clean.format(1)+' -nat 20s',45),'both':(clean.format(0)+' -beside-down 1',50),
 'sixty':('-rtt 140ms -down 60 -up 60 -loss 0',40),'phone':('-rtt 100ms -down 8 -up 0.72 -loss 0.3',45)}
KINDS={'quic':'quic','scrambled':'scrambled','ssh':'ssh','cdn':'cdn','xhttp':'xhttp','reality':'reality'}
def kind(line,w): return 'hop' if w=='quic' and line.startswith('ports') else KINDS[w]
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['case'],j['build'],j['run']))
jobs=[(f'{l}-{d}-{w}',i) for i in range(1,TIMES+1) for l in L for d in 'du' for w in KINDS if ONLY.fullmatch(f'{l}-{d}-{w}') and (f'{l}-{d}-{w}',BUILD,i) not in done]
ALL=[(f'{l}-{d}-{w}',i) for i in range(1,2) for l in L for d in 'du' for w in KINDS if ONLY.fullmatch(f'{l}-{d}-{w}')]
if MORE: # +N: so many runs more of each case than there are
    had={}
    for (c,b,r) in done:
        if b==BUILD: had[c]=max(had.get(c,0),r)
    names=list(dict.fromkeys(c for c,_ in ALL)); jobs=[(c,had.get(c,0)+k) for k in range(1,TIMES+1) for c in names]
lock=threading.Lock(); t0=time.time(); print(len(jobs),'runs',flush=True)
def one(c,i):
    line,d,w=c.split('-'); flags,secs=L[line]; n=f'{c}-{BUILD.replace(":","_").replace("+","_")}-{i}'
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{CL}'),'-server',str(D/f'bin/server-{SV}'),'-kinds',kind(line,w),'-name',n,'-for',f'{secs}s','-cpu','-wait','60s','-keep',str(D/f'logs/L-{n}.log'),'-keep-server',str(D/f'logs/L-{n}-srv.log'),*flags.split(),'-download' if d=='d' else '-upload','1000']
    if line=='move1': cmd+=['-newnet','20s'] if False else []
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=secs+240,env={**os.environ}); s=r.stdout+r.stderr
    j=dict(case=c,build=BUILD,run=i)
    if m:=re.search(r'(\d+) KB in\s+([\d.]+) s =\s+([\d.]+) KB/s,\s+([\d.]+) % of the line.*longest gap\s+([\d.]+) s',s): j.update(rate=float(m[3]),share=float(m[4]),gap=float(m[5]))
    if m:=re.search(r'messages (\d+):\s+([\d.]+) % within 3 s, mid ([\d.]+) s, 95 % ([\d.]+) s, most ([\d.]+) s; verdicts (\d+), lost (\d+), moves (\d+), again (\d+)',s): j.update(within=float(m[2]),mid=float(m[3]),p95=float(m[4]),most=float(m[5]),verdicts=int(m[6]),lost=int(m[7]),moves=int(m[8]),again=int(m[9]))
    if m:=re.search(r'the client ([\d.]+) s, the server ([\d.]+) s in ([\d.]+) s',s): j.update(cpu_client=float(m[1]),cpu_server=float(m[2]))
    if m:=re.search(r'connected in ([\d.]+) s',s): j['connected']=float(m[1])
    if 'rate' not in j: j['said']=s[-600:]
    with lock:
        with OUT.open('a') as f: f.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:6.0f} {n:30} {j.get('rate','-')} KB/s mid {j.get('mid','-')} p95 {j.get('p95','-')} cpu {j.get('cpu_client','-')}/{j.get('cpu_server','-')}"+(' '+j['said'][-200:] if 'said' in j else ''),flush=True)
def work():
    while True:
        with lock:
            if not jobs: return
            job=jobs.pop(0)
        try: one(*job)
        except Exception as e: print('FAILED',job,str(e)[:200],flush=True)
w=[threading.Thread(target=work) for _ in range(PAR)]
for t in w: t.start(); time.sleep(2)
for t in w: t.join()
print('done',flush=True)
