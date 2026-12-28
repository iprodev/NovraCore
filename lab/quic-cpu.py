#!/usr/bin/env python3
"""quic-cpu.py TIMES BUILD...: what each end takes to move data over a line that loses nothing: processor for each GB, and the most
memory each program had; one run at a time, the builds by turns; nothing else is to
run, nor another program of the same name. cpuram.jsonl."""
import json, os, re, subprocess, sys, threading, time
from pathlib import Path
D=Path(os.environ.get('LAB','.')).resolve(); OUT=D/'cpuram.jsonl'; TIMES=int(sys.argv[1]); BUILDS=sys.argv[2:]
def hwm(build,stop,seen):
    want={f'client-{build}':'client',f'server-{build}':'server'}
    while not stop.is_set():
        for p in os.listdir('/proc'):
            if p.isdigit():
                try:
                    e=os.path.basename(os.readlink(f'/proc/{p}/exe'))
                    if e in want:
                        for l in open(f'/proc/{p}/status'):
                            if l.startswith('VmHWM'): seen[want[e]]=max(seen.get(want[e],0),int(l.split()[1])/1024)
                except OSError: pass
        stop.wait(1)
for i in range(1,TIMES+1):
    for d in os.environ.get('DIRS','du'):
        for b in BUILDS if i%2 else BUILDS[::-1]:
            n=f'cpu-{d}-{b}-{i}'; seen={}; stop=threading.Event(); t=threading.Thread(target=hwm,args=(b,stop,seen)); t.start()
            r=subprocess.run([str(D/'bin/netlab'),'-client',str(D/f'bin/client-{b}'),'-server',str(D/f'bin/server-{b}'),'-kinds','quic','-name',n,'-for','40s','-cpu','-wait','60s','-rtt','60ms','-down','40','-up','40','-loss','0','-download' if d=='d' else '-upload','1000'],capture_output=True,text=True,timeout=300)
            stop.set(); t.join(); s=r.stdout+r.stderr; j=dict(dir=d,build=b,run=i)
            if m:=re.search(r'(\d+) KB in\s+([\d.]+) s =\s+([\d.]+) KB/s',s): j.update(kb=int(m[1]),rate=float(m[3]))
            if m:=re.search(r'the client ([\d.]+) s, the server ([\d.]+) s in ([\d.]+) s',s): j.update(client=float(m[1]),server=float(m[2]))
            j.update({k+'_mb':round(v,1) for k,v in seen.items()})
            if j.get('kb'): j.update(client_gb=round(j['client']*1e6/j['kb'],1),server_gb=round(j['server']*1e6/j['kb'],1))
            OUT.open('a').write(json.dumps(j)+'\n'); print(j,flush=True)
