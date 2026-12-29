#!/usr/bin/env python3
"""subscription.py PANEL SERVER ENGINE: the engine of a released app (novrad, out of its AppImage) with a subscription of two real servers; ways turned off on the second; that server goes off, and
the subscription is refreshed; it comes back, and it is refreshed again. What the app has each time."""
import http.cookiejar, json, os, re, shutil, signal, socket, ssl, subprocess, sys, tempfile, time, urllib.request
panel,S,N=[os.path.abspath(x) for x in sys.argv[1:4]]
d=tempfile.mkdtemp(prefix='sub-'); procs=[]
def port():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def run(name,*cmd):
    p=subprocess.Popen(cmd,stdout=open(f'{d}/{name}.log','ab'),stderr=subprocess.STDOUT); procs.append(p); return p
def sh(*cmd): return subprocess.run(cmd,capture_output=True,text=True,check=True).stdout
servers=[]
for i in (1,2):
    c=f'{d}/s{i}'; os.mkdir(c); api=port()
    sh(S,'init','-config',f'{c}/config.json','-address',f'127.0.0.1:{port()}','-api',f'127.0.0.1:{api}','-ssh','-ssh-listen',f'127.0.0.1:{port()}','-quic','-quic-listen',f'127.0.0.1:{port()}','-quic-obfs','-user','first')
    x=json.load(open(f'{c}/config.json')); x['api']['tls']=True; json.dump(x,open(f'{c}/config.json','w'))
    servers.append(dict(dir=c,cmd=(S,'run','-config',f'{c}/config.json')))
    servers[-1]['p']=run(f's{i}',*servers[-1]['cmd'])
time.sleep(2)
lines=[re.search(r'novra-api://\S+',sh(S,'panel','-config',f"{s['dir']}/config.json"))[0] for s in servers]
pp=port(); pc=f'{d}/panel/config.json'; os.mkdir(f'{d}/panel')
sh(panel,'init','-config',pc,'-listen',f'127.0.0.1:{pp}','-plain','-admin','admin','-password','a-long-password-1')
run('panel',panel,'run','-config',pc,'-v'); time.sleep(2)
jar=http.cookiejar.CookieJar(); o=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)); base=f'http://127.0.0.1:{pp}'
def api(m,path,body=None):
    r=urllib.request.Request(base+path,data=json.dumps(body).encode() if body is not None else None,method=m,headers={'Content-Type':'application/json','X-Novra-Panel':'1'})
    try: x=o.open(r,timeout=40).read()
    except urllib.error.HTTPError as e: raise SystemExit(f'{m} {path}: {e.code} {e.read()[:300]}')
    return json.loads(x) if x else None
api('POST','/api/login',{'name':'admin','password':'a-long-password-1'})
for i,l in enumerate(lines): servers[i]['id']=api('POST','/api/servers',{'line':l,'name':['Poland','Germany'][i]})['id']
cu=api('POST','/api/customers',{'name':'ali'}); url=base+cu['page']
nd=f'{d}/novrad'; run('novrad',N,'-dir',nd,'-v'); time.sleep(2)
k=socket.socket(socket.AF_UNIX); k.connect(f'{nd}/novrad.sock'); f=k.makefile('rw'); n=0
def call(m,**p):
    global n; n+=1; f.write(json.dumps(dict(jsonrpc='2.0',id=n,method=m,params=p))+'\n'); f.flush()
    while True:
        x=json.loads(f.readline())
        if x.get('id')==n:
            if 'error' in x: raise SystemExit(f"{m}: {x['error']}")
            return x['result']
def has(what):
    l=call('profiles.list'); print(f'{what:52}',', '.join(f"{p['name']} ({len(p['chains'])} ways, off: {p.get('off',[])})" for p in l),flush=True); return l
print('engine:',sh(N,'version').strip(),'| panel:',sh(panel,'version').split('\n')[0])
call('profiles.import',url=url); l=has('added')
g=[p for p in l if p['name']=='Germany'][0]; prof=call('profiles.get',id=g['id'])
for i in (0,2): prof['chains'][i]['off']=True
call('profiles.put',profile=prof,replace=True); has('the user turned two ways off')
time.sleep(35)  # a round of the panel's
servers[1]['p'].send_signal(signal.SIGTERM); servers[1]['p'].wait(); t=time.time()
p1=[p for p in l if p['name']=='Poland'][0]
print('refreshed:',call('profiles.refresh',id=p1['id']),f'{time.time()-t:.1f} s'); has('Germany off, the subscription refreshed')
time.sleep(70); t=time.time()
print('refreshed:',call('profiles.refresh',id=p1['id']),f'{time.time()-t:.1f} s'); has('the same, off for over a minute')
servers[1]['p']=run('s2',*servers[1]['cmd']); time.sleep(35)
print('refreshed:',call('profiles.refresh',id=p1['id'])); has('Germany back, refreshed again')
for p in reversed(procs):
    p.terminate()
for p in procs: p.wait()
shutil.rmtree(d)
