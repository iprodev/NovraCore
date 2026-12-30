#!/usr/bin/env python3
"""off.py RUNS CLIENT...: with all the ways of the project's servers in the links' three forms, on a network only decoys get through and that stops each connection after few packets: when it is connected over DNS, and when the session leaves that. LAB names the folder that has bin/ (netlab, client-NAME, and SERVER, server-rel79 if not given) and logs/."""
import os,re,subprocess,sys,threading
runs,vs=int(sys.argv[1]),sys.argv[2:]; os.chdir(os.environ.get('LAB','.')); server=os.environ.get('SERVER','server-rel79')
few='-rule count -of tcp -count 35-51 -resets cdn.lab.test -hops 13 -cdns 33'
N={'dark':f'-dark server,cdn-udp {few}','dark, no word':f'-dark server,cdn-udp {few} -unheard 100','udp dark':f'-dark cdn-udp,udp {few}'}
jobs=[(n,v,r) for r in range(1,runs+1) for n in N for v in vs]; out={}; lock=threading.Lock()
def one(n,v,r):
    tag=f"off-{n.replace(' ','').replace(',','')}-{v}-{r}"
    cmd=f'bin/netlab -client bin/client-{v} -server bin/{server} -name {tag} -for 35s -wait 100s -events -keep logs/{tag}.log -rtt 110ms -loss 0.3 -down 8 -up 1.5 -chain 1800 -way real-true-dns -forms whole,decoy,split {N[n]}'.split()
    s=subprocess.run(cmd,capture_output=True,text=True,timeout=300).stdout
    m=re.search(r'connected in ([\d.]+)',s); mv=re.findall(r'([\d.]+) (connected|moved) \(([^)]*)\)',s); msg=re.search(r'messages ([\d.]+) %.*?mid ([\d.]+) s, 90',s)
    with lock: out.setdefault((n,v),[]).append((m[1] if m else None,' '.join(f'{a} {c}' for a,b,c in mv),msg and msg[1]+' % page '+msg[2]))
def work():
    while True:
        with lock:
            if not jobs: return
            j=jobs.pop(0)
        try: one(*j)
        except Exception as e: print('FAILED',j,str(e)[:200])
ws=[threading.Thread(target=work) for _ in range(4)]
for w in ws: w.start()
for w in ws: w.join()
for k in sorted(out): 
    for o in out[k]: print(f'{k[0]:14} {k[1]:8}',*o,sep=' | ')
