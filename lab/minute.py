#!/usr/bin/env python3
"""minute.py CLIENT[:SERVER] TIMES [REGEX] [PARALLEL]: how soon a client that knows nothing is connected where the CDN's name is stopped, so that behind a decoy
alone does one get through, and every connection over TCP after few packets, by how many of the words that one was cut are lost (u3: 3 per cent; u100: all, the
filter says nothing). one-dark: one way comes up, and the server's own address does not answer. LAB names the folder that has bin/ (netlab, client-NAME, server-NAME)
and logs/. What each run said goes to minute.jsonl there; one that is there is not made again."""
import json, os, re, shutil, subprocess, sys, threading, time
from pathlib import Path
D=Path(os.environ.get('LAB','.')).resolve(); OUT=D/'minute.jsonl'
BUILD,TIMES=sys.argv[1],int(sys.argv[2]); CLIENT,SERVER=BUILD.split(':') if ':' in BUILD else (BUILD,BUILD)
ONLY=re.compile(sys.argv[3] if len(sys.argv)>3 else '.*'); PAR=int(sys.argv[4]) if len(sys.argv)>4 else 4
line='-rtt 110ms -loss 0.3 -down 8 -up 1.5'; three='-forms whole,decoy,split'; few='-rule count -of tcp -count 35-51'
name='-resets cdn.lab.test -hops 13 -cdns 33'; itself='itself-udp+itself-tcp'
N={}
for u in (0,3,100):
    N[f'cdn-u{u}']=f'{line} -kinds cdn {three} -dark server,cdn-udp {few} {name} -unheard {u}'
    N[f'xhttp-u{u}']=f'{line} -kinds xhttp {three} -dark server,cdn-udp {few} {name} -unheard {u}'
    # with the ways of the project's own servers, and the links' three forms: the server's own address is dark, or open
    N[f'all3-u{u}']=f'{line} -way real-true-dns {three} -dark server,cdn-udp -shut {itself} {few} {name} -unheard {u}'
    N[f'all3dns-u{u}']=f'{line} -way real-true-dns {three} -dark server,cdn-udp {few} {name} -unheard {u}'
    N[f'all-u{u}']=f'{line} -way real-true-dns -dark server,cdn-udp -shut {itself} {few} {name} -unheard {u}'
    # the same where a connection that gets through is not stopped
    N[f'cdnok-u{u}']=f'{line} -kinds cdn {three} -dark server,cdn-udp {name} -unheard {u}'
    N[f'allok-u{u}']=f'{line} -way real-true-dns -dark server,cdn-udp -shut {itself} {name} -unheard {u}'
N['one-dark']=f'{line} -kinds cdn,tls,reality,ssh,scrambled -forms whole -dark server,cdn-udp {few}'
for k,v in json.loads(os.environ.get('NETS','{}')).items(): N[k]=v
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['net'],j['build'],j['run']))
jobs=[(n,i) for i in range(1,TIMES+1) for n in N if ONLY.fullmatch(n) and (n,CLIENT,i) not in done]
lock=threading.Lock(); t0=time.time(); print(len(jobs),'runs',flush=True)
def one(n,i):
    tag=f'{n}-{CLIENT}-{i}'; w=D/'work'/tag; shutil.rmtree(w,ignore_errors=True); w.mkdir(parents=True)
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{CLIENT}'),'-server',str(D/f'bin/server-{SERVER}'),'-name',tag,'-for',os.environ.get('FOR','4s'),'-keep',str(D/f'logs/{tag}.log'),'-results',str(w/'r.json'),'-events','-wait','150s','-chain','1800',*N[n].split()]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=400); s=r.stdout+r.stderr
    j=dict(net=n,build=CLIENT,run=i,connected=None)
    if (w/'r.json').exists():
        x=json.loads((w/'r.json').read_text().strip().split('\n')[-1]); j['connected']=x['connected']; j['conns']=x['conns']
    else: j['said']=s[-300:]
    m=re.search(r'(\d+) cut, (\d+) of them without a word',s); j['cut']=[int(m[1]),int(m[2])] if m else None
    log=(D/f'logs/{tag}.log').read_text(errors='replace'); m=re.search(r'msg=connected .*?chain="relay > ([^ ]+)',log); j['over']=m[1] if m else None
    with lock:
        with OUT.open('a') as f: f.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:6.0f} {tag:26} connected {j['connected'] if j['connected'] is None else round(j['connected'],1)} over {j['over']} cut {j['cut']}",flush=True)
    shutil.rmtree(w,ignore_errors=True)
def work():
    while True:
        with lock:
            if not jobs: return
            job=jobs.pop(0)
        try: one(*job)
        except Exception as e: print('FAILED',job,str(e)[:300],flush=True)
ws=[threading.Thread(target=work) for _ in range(PAR)]
for t in ws: t.start(); time.sleep(1)
for t in ws: t.join()
rs=[json.loads(l) for l in OUT.open()]
for n in N:
    of=[r for r in rs if r['net']==n and r['build']==CLIENT]
    if of and ONLY.fullmatch(n): print(f"{n:12} {CLIENT:8}",' '.join('—' if r['connected'] is None else '%.1f'%r['connected'] for r in of),'over',sorted({str(r['over']) for r in of}))
