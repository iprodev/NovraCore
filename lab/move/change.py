#!/usr/bin/env python3
"""The real program on a real tunnel device, whose machine goes from one network (wifi) to another
(mobile) and back while it is connected. Each network has a resolver of its own, which is out of
reach on the other; each knows the inside names by an address of its own."""
import os,shutil,subprocess,sys,time
sys.argv,argv=[sys.argv[0]],sys.argv[1:]
import importlib.util
spec=importlib.util.spec_from_file_location('real',os.path.join(os.path.dirname(os.path.abspath(__file__)),'names.py'))
real=importlib.util.module_from_spec(spec); spec.loader.exec_module(real)
sh,B,R,ASK,clean=real.sh,real.B,real.R,real.ASK,real.clean
# a resolver answers those of its own network alone
RESOLVER=real.RESOLVER.replace("n,out=answer(q,addr); seen[n]=seen.get(n,0)+1","n,out=answer(q,addr); seen[n]=seen.get(n,0)+1\n        if frm[0].rsplit('.',1)[0]!=at.rsplit('.',1)[0]: print('NOT-MINE',n,flush=True); continue")
WEB='''
import socket,threading
def serve(addr,word):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((addr,80)); s.listen(20)
    while True:
        c,_=s.accept(); c.recv(4096); c.sendall(('HTTP/1.1 200 OK\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n%s'%(len(word),word)).encode()); c.close()
for a,w in (('203.0.113.10','wifi'),('203.0.113.11','mobile'),('203.0.113.20','outside')): threading.Thread(target=serve,args=(a,w)).start()
'''
def main(version):
    clean(); d=R+'change-'+version; shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
    os.makedirs('/etc/netns/nclient',exist_ok=True)
    def resolv(server): open('/etc/netns/nclient/resolv.conf','w').write('nameserver %s\n'%server)  # the same file: it is mounted over /etc/resolv.conf
    resolv('10.77.0.53')
    sh('ip','netns','add','nclient'); sh('ip','netns','add','nserver')
    C=['ip','netns','exec','nclient']; S=['ip','netns','exec','nserver']
    for i in (0,1):
        sh('ip','link','add','nvc%d'%i,'netns','nclient','type','veth','peer','name','nvs%d'%i,'netns','nserver')
        for a in ('10.7%d.0.1/24'%(7+i),'10.7%d.0.53/24'%(7+i)): sh(*S,'ip','addr','add',a,'dev','nvs%d'%i)
        sh(*S,'ip','link','set','nvs%d'%i,'up')
        sh(*C,'ip','addr','add','10.7%d.0.2/24'%(7+i),'dev','nvc%d'%i)
    sh(*S,'ip','link','set','lo','up'); sh(*C,'ip','link','set','lo','up')
    for a in ('198.51.100.1/32','198.51.100.9/32','203.0.113.10/32','203.0.113.11/32','203.0.113.20/32'): sh(*S,'ip','addr','add',a,'dev','lo')
    def on(i):
        "the machine is on network i from now on, as a phone or a laptop is told: the other is gone"
        sh(*C,'ip','link','set','nvc%d'%(1-i),'down')
        sh(*C,'ip','link','set','nvc%d'%i,'up'); sh(*C,'ip','route','replace','default','via','10.7%d.0.1'%(7+i))
        resolv('10.7%d.0.53'%(7+i))
    on(0)
    if os.environ.get('LATE'): resolv('') if False else open('/etc/netns/nclient/resolv.conf','w').write('# no line yet\n')
    procs=[]
    def go(name,cmd):
        f=open(d+'/'+name+'.log','w'); p=subprocess.Popen(cmd,stdout=f,stderr=f); procs.append(p); return p
    go('wifi',[*S,'python3','-c',RESOLVER,'10.77.0.53','network','203.0.113.10'])
    go('mobile',[*S,'python3','-c',RESOLVER,'10.78.0.53','network','203.0.113.11'])
    go('outside',[*S,'python3','-c',RESOLVER,'198.51.100.9','outside','203.0.113.20'])
    go('web',[*S,'python3','-c',WEB])
    key=d+'/key'; sh(B+'tunnelserver','-keygen','-key',key)
    go('server',[*S,B+'tunnelserver','-zone','t.example','-key',key,'-listen','198.51.100.1:5399'])
    link=sh(B+'tunnelserver','-zone','t.example','-key',key,'-link','198.51.100.1:5399').stdout.strip()
    novra=B+'novra-'+version; store=d+'/store'
    run=lambda *a: sh(novra,*a).stdout.strip()
    pid=run('profile','add','-dir',store,link)
    for k,v in (('socks5.listen','127.0.0.1:1080'),('health.targets','198.51.100.9:53'),('tun.enabled','true'),('tun.name','novranm0'),('tun.dns','tcp://198.51.100.9'),
                ('routing.rules','[{"domain_suffix":["inside.test"],"action":"direct"}]')): run('settings','set','-dir',store,k,v)
    go('client',[*C,novra,'connect','-dir',store,'-v',pid])
    t=time.time()
    while 'msg=connected' not in open(d+'/client.log').read():
        if time.time()-t>40: print(open(d+'/client.log').read()[-3000:]); clean(); sys.exit('not connected')
        time.sleep(.1)
    time.sleep(1)
    print('== %s: connected after %.1f s'%(version,time.time()-t-1))
    def look(where,n):
        "an application asks for two names over the device, and gets a page of a third through the proxy"
        print(sh(*C,'python3','-c',ASK,'%s%d.inside.test'%(where,n),'%s%d-2.inside.test'%(where,n)).stdout,end='')
        began=time.time()
        r=sh(*C,'curl','-s','-m','20','--socks5-hostname','127.0.0.1:1080','http://page-%s%d.inside.test/'%(where,n),check=False)
        print('%-28s %-14s %5.2f s'%('page through the proxy',r.stdout or 'curl %d'%r.returncode,time.time()-began),flush=True)
    look('wifi',1)
    if os.environ.get('LATE'):
        resolv('10.77.0.53'); time.sleep(2); look('line',1)
    on(1); time.sleep(2); look('mobile',1); look('mobile',2)
    on(0); time.sleep(2); look('wifi',2)
    for l in open(d+'/client.log').read().splitlines():
        if 'not resolved' in l or 'do not answer' in l or 'are others now' in l: print('  ',l[l.index('level='):][:230])
    for w in ('wifi','mobile'): print('   asked of %s:'%w,' '.join(open(d+'/%s.log'%w).read().replace(' ','×').split()))
    for p in procs: p.terminate()
    clean()
for v in argv: main(v)
