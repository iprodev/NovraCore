#!/usr/bin/env python3
"""The real program on a real tunnel device, in a network of its own whose resolver loses the first
packet for each name under lost.inside.test and never answers for those under silent.inside.test."""
import os,shutil,signal,socket,struct,subprocess,sys,threading,time
B=os.environ.get('LAB','.')+'/bin/'; R=os.environ.get('LAB','.')+'/run/'
def sh(*a,**k): return subprocess.run(a,check=k.pop('check',True),capture_output=True,text=True,**k)
RESOLVER='''
import socket,struct,sys,threading
at,kind,addr=sys.argv[1],sys.argv[2],sys.argv[3]
seen={}
def answer(q,addr):
    i=12
    while q[i]: i+=1+q[i]
    typ=struct.unpack('>H',q[i+1:i+3])[0]
    name=[];j=12
    while q[j]: name.append(q[j+1:j+1+q[j]].decode()); j+=1+q[j]
    n='.'.join(name).lower()
    a=typ==1
    out=q[:2]+b'\\x81\\x80'+b'\\0\\1'+(b'\\0\\1' if a else b'\\0\\0')+b'\\0\\0\\0\\0'+q[12:i+5]
    if a: out+=b'\\xc0\\x0c\\0\\1\\0\\1\\0\\0\\0\\x3c\\0\\4'+socket.inet_aton(addr)
    return n,out
if kind=='network':
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((at,53))
    while True:
        q,frm=s.recvfrom(4096)
        n,out=answer(q,addr); seen[n]=seen.get(n,0)+1
        print(n,seen[n],flush=True)
        if n.endswith('silent.inside.test') or n.endswith('lost.inside.test') and seen[n]==1: continue
        s.sendto(out,frm)
else:
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((at,53)); s.listen(50)
    def one(c):
        f=c.makefile('rb')
        while True:
            l=f.read(2)
            if len(l)<2: return
            q=f.read(struct.unpack('>H',l)[0]); n,out=answer(q,addr); print(n,flush=True)
            c.sendall(struct.pack('>H',len(out))+out)
    while True:
        c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
'''
ASK='''
import socket,struct,sys,threading,time
out=[]
def ask(name):
    q=struct.pack('>HHHHHH',7,0x100,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+b'\\0\\0\\1\\0\\1'
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(15); t=time.time(); s.sendto(q,('192.0.2.53',53))
    try:
        a=s.recv(4096); code=a[3]&15; n=struct.unpack('>H',a[6:8])[0]
        got=socket.inet_ntoa(a[-4:]) if n else 'rcode %d'%code
    except Exception as e: got=repr(e)
    out.append((name,got,time.time()-t))
ts=[threading.Thread(target=ask,args=(n,)) for n in sys.argv[1:]]
[t.start() for t in ts]; [t.join() for t in ts]
for n,g,t in sorted(out): print('%-28s %-14s %5.2f s'%(n,g,t))
'''
def clean():
    for n in ('nclient','nserver'):
        p=sh('ip','netns','pids',n,check=False).stdout.split()
        for x in p:
            try: os.kill(int(x),9)
            except Exception: pass
        sh('ip','netns','del',n,check=False)
def main(version):
    clean(); d=R+version; shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
    os.makedirs('/etc/netns/nclient',exist_ok=True); open('/etc/netns/nclient/resolv.conf','w').write('nameserver 10.77.0.53\n')
    sh('ip','netns','add','nclient'); sh('ip','netns','add','nserver')
    sh('ip','link','add','nvc0','netns','nclient','type','veth','peer','name','nvs0','netns','nserver')
    C=['ip','netns','exec','nclient']; S=['ip','netns','exec','nserver']
    for a in ('10.77.0.1/24','10.77.0.53/24'): sh(*S,'ip','addr','add',a,'dev','nvs0')
    sh(*S,'ip','link','set','lo','up'); sh(*S,'ip','link','set','nvs0','up')
    for a in ('198.51.100.1/32','198.51.100.9/32'): sh(*S,'ip','addr','add',a,'dev','lo')
    sh(*C,'ip','addr','add','10.77.0.2/24','dev','nvc0'); sh(*C,'ip','link','set','lo','up'); sh(*C,'ip','link','set','nvc0','up'); sh(*C,'ip','route','add','default','via','10.77.0.1')
    procs=[]
    def go(name,cmd):
        f=open(d+'/'+name+'.log','w'); p=subprocess.Popen(cmd,stdout=f,stderr=f); procs.append(p); return p
    go('network',[*S,'python3','-c',RESOLVER,'10.77.0.53','network','203.0.113.10'])
    go('outside',[*S,'python3','-c',RESOLVER,'198.51.100.9','outside','203.0.113.20'])
    key=d+'/key'; sh(B+'tunnelserver','-keygen','-key',key)
    go('server',[*S,B+'tunnelserver','-zone','t.example','-key',key,'-listen','198.51.100.1:5399'])
    link=sh(B+'tunnelserver','-zone','t.example','-key',key,'-link','198.51.100.1:5399').stdout.strip()
    novra=B+'novra-'+version; store=d+'/store'
    run=lambda *a: sh(novra,*a).stdout.strip()
    pid=run('profile','add','-dir',store,link)
    for k,v in (('socks5.listen','off'),('health.targets','198.51.100.9:53'),('tun.enabled','true'),('tun.name','novranm0'),('tun.dns','tcp://198.51.100.9'),
                ('routing.rules','[{"domain_suffix":["inside.test"],"action":"direct"}]')): run('settings','set','-dir',store,k,v)
    go('client',[*C,novra,'connect','-dir',store,'-v',pid])
    t=time.time()
    while 'msg=connected' not in open(d+'/client.log').read():
        if time.time()-t>40: print(open(d+'/client.log').read()[-3000:]); clean(); sys.exit('not connected')
        time.sleep(.1)
    time.sleep(1)
    print('== %s: connected after %.1f s'%(version,time.time()-t-1))
    names=['a.lost.inside.test','b.lost.inside.test','well.inside.test','a.silent.inside.test','b.silent.inside.test','elsewhere.test']
    # one that answers is asked first, so that its first packet is no question of the program's start
    print(sh(*C,'python3','-c',ASK,*names).stdout,end='')
    log=open(d+'/client.log').read()
    print('   asked of the network:',' '.join(open(d+'/network.log').read().replace(' ','×').split()))
    print('   asked through the tunnel:',' '.join(open(d+'/outside.log').read().split()))
    for l in log.splitlines():
        if 'not resolved' in l or 'do not answer' in l: print('  ',l[l.index('level='):][:230])
    for p in procs: p.terminate()
    clean()
if __name__=="__main__":
    for v in sys.argv[1:]: main(v)
