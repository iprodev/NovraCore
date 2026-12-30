#!/usr/bin/env python3
"""cheap.py BUILD TIMES [REGEX] [PARALLEL]: both ends of BUILD (CLIENT+SERVER for two) over the networks core v0.100.0 and v0.101.0 were measured by, of short
connections through a CDN, and over TLS straight to the server (t*: its own certificate; a*: one of an authority's). LAB names the folder that has bin/ (netlab, client-NAME, server-NAME) and logs/. What each run said goes to runs.jsonl there; one that is there
is not made again. With CAPTURE set each is captured, for cheap-setup.py."""
import json, os, re, shutil, subprocess, sys, threading, time
from pathlib import Path
D=Path(os.environ.get('LAB','.')).resolve(); OUT=D/'runs.jsonl'
BUILD,TIMES=sys.argv[1],int(sys.argv[2]); CLIENT,SERVER=BUILD.split('+') if '+' in BUILD else (BUILD,BUILD)
ONLY=re.compile(sys.argv[3] if len(sys.argv)>3 else '.*'); PAR=int(sys.argv[4]) if len(sys.argv)>4 else 3
line='-rtt 110ms -loss 0.3 -down 8 -up 1.5'; bad='-rtt 150ms -loss 2 -down 6 -up 1.5'
whole='-kinds cdn -forms whole -dark server,cdn-udp'; h2='-kinds xhttp -forms whole -dark server,cdn-udp'
c='-rule count -of tcp -count '; itself='itself-udp+itself-tcp'
# name: flags, seconds
N={
 'c35':  (f'{line} {whole} {c}35-51',60),    
 'c35d': (f'{line} {whole} {c}35-51 -download 60',60),
 'c24':  (f'{line} {whole} {c}24-30',60),    
 'c27':  (f'{line} {whole} {c}27-68',60),    
 'c35r': (f'{bad} {whole} {c}35-51',60),     
 'x35':  (f'{line} {h2} {c}35-51',60),       
 'pool': (f'{line} -way real-true-dns -dark server,cdn-udp -pool 150/35/24 -shut {itself}',110),
 'ok':   (f'{line} {whole}',60),             
 'okst': (f'{line} {whole} -stands 30s/4s',60),
 'okd':  (f'{line} {whole} -download 60',60),
 'oks':  (f'{line} {whole} -download 60 -seconds',30), # and each second of the first
 'okl':  (f'{line} {whole} -download 60',180), # the same, longer: to tell builds apart
 'c120': (f'{line} {whole} {c}111-171',60),
 'c120d':(f'{line} {whole} {c}111-171 -download 60',60),
 'shut': (f'{line} {whole} {c}35-51 -cdns 3 -dark-at 203.0.113.3@30s',60),
}
thin='-rtt 230ms -loss 2 -down 0.32 -up 0.32'; m1='-rtt 230ms -loss 2 -down 1 -up 1'  # 40 KB a second, and a megabit
N.update({'th35':(f'{thin} {whole} {c}35-51',80),'th35d':(f'{thin} {whole} {c}35-51 -download 80',80),'m35':(f'{m1} {whole} {c}35-51',80),'m35d':(f'{m1} {whole} {c}35-51 -download 80',80),'th35l':(f'{thin} {whole} {c}35-51 -cdns 33',80),'st35l':(f'{line} {whole} {c}35-51 -stands 20s/4s -cdns 33',110),'st35k':(f'{line} {whole} {c}35-51 -stands 20s/4s -cdn-list 33',110),'d26':(f'{line} {whole} {c}35-51 -cdns 33 -dark-at 203.0.113.3@30s,203.0.113.4@30s,203.0.113.5@30s,203.0.113.6@30s,203.0.113.7@30s,203.0.113.8@30s,203.0.113.9@30s,203.0.113.10@30s,203.0.113.11@30s,203.0.113.12@30s,203.0.113.13@30s,203.0.113.14@30s,203.0.113.15@30s,203.0.113.16@30s,203.0.113.17@30s,203.0.113.18@30s,203.0.113.19@30s,203.0.113.20@30s,203.0.113.21@30s,203.0.113.22@30s,203.0.113.23@30s,203.0.113.24@30s,203.0.113.25@30s,203.0.113.26@30s,203.0.113.27@30s,203.0.113.28@30s',80),'tha':(f'{thin} -way real-true-dns {c}35-51',80)})
for f in ('split','records','disorder','oob','decoy'): N['f-'+f]=(f'{line} -kinds cdn -forms {f} -dark server,cdn-udp {c}35-51',60)
direct='-kinds tls -forms whole'  # the way over TLS straight to the server
for k,v in {'t35':'35-51','t24':'24-30','t27':'27-68','t120':'111-171'}.items(): N[k]=(f'{line} {direct} {c}{v}',60)
N['t35d']=(f'{line} {direct} {c}35-51 -download 60',60); N['tok']=(f'{line} {direct}',60); N['t35r']=(f'{bad} {direct} {c}35-51',60); N['tokd']=(f'{line} {direct} -download 60',60)
for f in ('split','records','disorder','oob','decoy'): N['tf-'+f]=(f'{line} -kinds tls -forms {f} {c}35-51',60)
signed=direct+' -own-chain 2800'  # the same, its certificate from an authority, as long as Let's Encrypt's
for k,v in {'a35':'35-51','a24':'24-30','a27':'27-68','a120':'111-171'}.items(): N[k]=(f'{line} {signed} {c}{v}',60)
N['a35d']=(f'{line} {signed} {c}35-51 -download 60',60); N['aok']=(f'{line} {signed}',60); N['a35r']=(f'{bad} {signed} {c}35-51',60); N['aokd']=(f'{line} {signed} -download 60',60); N['a120d']=(f'{line} {signed} {c}111-171 -download 60',60)
for f in ('split','records','disorder','oob','decoy'): N['af-'+f]=(f'{line} -kinds tls -own-chain 2800 -forms {f} {c}35-51',60)
three='-forms whole,decoy,split'  # as the links have them since 28 December
N.update({'l35':(f'{line} -kinds cdn {three} -dark server,cdn-udp {c}35-51',60),'lx35':(f'{line} -kinds xhttp {three} -dark server,cdn-udp {c}35-51',60),'lt35':(f'{line} -kinds tls {three} {c}35-51',60),
 'lok':(f'{line} -kinds cdn {three} -dark server,cdn-udp',60),'lxok':(f'{line} -kinds xhttp {three} -dark server,cdn-udp',60),'ltok':(f'{line} -kinds tls {three}',60),
 # and where the CDN's name is stopped as well, so that behind a decoy alone does one get through
 'n35':(f'{line} -kinds cdn {three} -dark server,cdn-udp {c}35-51 -resets cdn.lab.test -hops 13 -cdns 33',60),'nx35':(f'{line} -kinds xhttp {three} -dark server,cdn-udp {c}35-51 -resets cdn.lab.test -hops 13 -cdns 33',60),
 'nok':(f'{line} -kinds cdn {three} -dark server,cdn-udp -resets cdn.lab.test -hops 13 -cdns 33',60),'nxok':(f'{line} -kinds xhttp {three} -dark server,cdn-udp -resets cdn.lab.test -hops 13 -cdns 33',60)})
# how soon it is connected the first time, there and where each connection is let through longer
for k in ('l35','lx35','lt35'): N[k+'s']=(N[k][0],4)
N['l120s']=(f'{line} -kinds cdn {three} -dark server,cdn-udp {c}111-171',4); N['l24s']=(f'{line} -kinds cdn {three} -dark server,cdn-udp {c}24-30',4)
N['l35ms']=(f'{line} -kinds cdn {three} -dark server,cdn-udp {c}35-51 -cdns 33 -hops 13',4)
# the same with all the ways of the project's own servers: through the CDN alone, and with the server's own address open
N['r35s']=(f'{line} -way real-true-dns -dark server,cdn-udp {c}35-51 -shut {itself}',4); N['ro35s']=(f'{line} -way real-true-dns {c}35-51 -dark cdn-udp,udp',4)
N['r35ms']=(f'{line} -way real-true-dns -dark server,cdn-udp {c}35-51 -shut {itself} -cdns 33 -hops 13',4); N['rok']=(f'{line} -way real-true-dns',4); N['rcdn']=(f'{line} -way real-true-dns -dark server,cdn-udp',4)
N['rn']=(f'{line} -way real-true-dns -dark server,cdn-udp -shut {itself} -resets cdn.lab.test -cdns 33 -hops 13',4)
done=set()
if OUT.exists():
    for l in OUT.open(): j=json.loads(l); done.add((j['net'],j['build'],j['run']))
jobs=[(n,i) for i in range(1,TIMES+1) for n in N if ONLY.fullmatch(n) and (n,BUILD,i) not in done]
lock=threading.Lock(); t0=time.time(); print(len(jobs),'runs',flush=True)
def one(n,i):
    flags,secs=N[n]; tag=f'{n}-{BUILD}-{i}'; w=D/'work'/tag; shutil.rmtree(w,ignore_errors=True); w.mkdir(parents=True)
    cmd=[str(D/'bin/netlab'),'-client',str(D/f'bin/client-{CLIENT}'),'-server',str(D/f'bin/server-{SERVER}'),'-name',tag,'-for',f'{secs}s','-keep',str(D/f'logs/{tag}.log'),'-results',str(w/'r.json'),
         '-events','-cpu','-wait','120s','-chain','1800',*flags.split()]
    if os.environ.get('CAPTURE'): cmd+=['-capture',str(D/f'logs/{tag}.pcap')]
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=secs+300); s=r.stdout+r.stderr
    j=dict(net=n,build=BUILD,run=i,secs=secs)
    if (w/'r.json').exists():
        x=json.loads((w/'r.json').read_text().strip().split('\n')[-1]); waits,sent=x['waits'],x['sent']
        good=[a for a,v in zip(sent,waits) if 0<=v<=3]
        came=sorted(a+v for a,v in zip(sent,waits) if v>=0); gap=at=0; last=0
        for k in came+[secs]:
            if k-last>gap: gap,at=k-last,last
            last=max(last,k)
        j.update(share=100*len(good)/max(len(sent),1),gap=round(gap,1),gap_at=round(at,1),connected=x['connected'],page=sorted(x['pages'])[len(x['pages'])//2] if x['pages'] else None,
          pages=len(x['pages']),notwhole=x['not_whole'],stopped=x['stopped'],conns=x['conns'],packets=x['packets'],kb=x['kb'],late=[(round(a,1),round(v,1)) for a,v in zip(sent,waits) if not 0<=v<=3],each=[round(v,2) for v in x['pages']])
    else: j['said']=s[-500:]
    m=re.search(r'(\d+) KB/s',s[s.find('download'):]) if 'download' in s else None
    j['events']=s
    try:
        log=(D/f'logs/{tag}.log').read_text(errors='replace'); so=[l for l in log.split('\n') if 'short connections so far' in l]
        tried=log.count('msg="an address of the CDN was tried"'); made=len(re.findall(r'an address of the CDN was tried.*? far="it answered"',log))
        j['tried']=tried; j['made']=made
        if so: z=re.search(r'"short connections"=(\d+).*"TCP begun"=(\d+)',so[-1]); j['begun']=round(int(z[2])/int(z[1]),2)
    except Exception as e: j['begunerr']=str(e)
    with lock:
        with OUT.open('a') as f: f.write(json.dumps(j)+'\n')
        print(f"{time.time()-t0:6.0f} {tag:16} {j.get('share',-1):5.1f} % gap {j.get('gap','-')} at {j.get('gap_at','-')} connected {j.get('connected',-1):.1f} page {j.get('page') or -1:.2f} x{j.get('pages','-')} KB {j.get('kb',-1):.0f} packets {j.get('packets','-')} stopped {j.get('stopped','-')}/{j.get('conns','-')} begun for each {j.get('begun','-')}, tried {j.get('tried','-')} made {j.get('made','-')}",flush=True)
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
