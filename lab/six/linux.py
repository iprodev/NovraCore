#!/usr/bin/env python3
"""The real program on a real tunnel device, on a network with IPv6 (wifi), on one without (mobile), and
from the one to the other and back: sites that go directly by their name, directly by their address, and
through the tunnel, each with an address of both kinds. Needs root, and a kernel that has IPv6."""
import os,re,shutil,statistics,subprocess,sys,time
B=os.path.abspath(sys.argv[1])+'/'; VERSIONS=sys.argv[2:]
for k in list(os.environ):
    if k.lower().endswith('_proxy'): del os.environ[k]
HAS6=os.path.exists('/proc/net/if_inet6') # without, what is asked of IPv6 fails, and the rest is measured
def sh(*a,**k): return subprocess.run(a,check=k.pop('check',HAS6 or not any('2001:' in x or '2606:' in x for x in a)),capture_output=True,text=True,**k)
SITES={'site.inside.test':('203.0.113.10','2001:db8:10::10'),'listed.test':('203.0.113.11','2001:db8:11::11'),'far.test':('203.0.113.20','2001:db8:20::20')}
WHAT={'site.inside.test':'direct by its name','listed.test':'direct by its address','far.test':'through the tunnel'}
# what the program looks for the server's IPv6 at
ALWAYS=(('1.1.1.1','2606:4700:4700::1111'),('8.8.8.8','2001:4860:4860::8888'))
# the server's IPv6: has; none; docker (none, as in a container, where the system says so in other words); dead (it has some that leads nowhere)
SERVER6=os.environ.get('SERVER6','has')
RESOLVER='''
import socket,struct,sys,threading
at,kind=sys.argv[1],sys.argv[2]
ZONE=%r
def answer(q):
    i=12; name=[]
    while q[i]: name.append(q[i+1:i+1+q[i]].decode()); i+=1+q[i]
    typ=struct.unpack('>H',q[i+1:i+3])[0]; n='.'.join(name).lower(); z=ZONE.get(n)
    if z and (kind=='network')!=n.endswith('inside.test'): z=None
    rr=b''
    if z and typ==1: rr=b'\\xc0\\x0c\\0\\1\\0\\1\\0\\0\\0\\x3c\\0\\4'+socket.inet_aton(z[0])
    if z and typ==28: rr=b'\\xc0\\x0c\\0\\x1c\\0\\1\\0\\0\\0\\x3c\\0\\x10'+socket.inet_pton(socket.AF_INET6,z[1])
    print(n,typ,flush=True)
    return q[:2]+(b'\\x81\\x80' if z else b'\\x81\\x83')+b'\\0\\1'+(b'\\0\\1' if rr else b'\\0\\0')+b'\\0\\0\\0\\0'+q[12:i+5]+rr
if kind=='network':
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((at,53))
    while True:
        q,frm=s.recvfrom(4096); s.sendto(answer(q),frm)
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((at,53)); s.listen(50)
def one(c):
    f=c.makefile('rb')
    while True:
        l=f.read(2)
        if len(l)<2: return
        out=answer(f.read(struct.unpack('>H',l)[0])); c.sendall(struct.pack('>H',len(out))+out)
while True:
    c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
'''%SITES
WEB='''
import socket,ssl,sys,threading
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1]+'.crt',sys.argv[1]+'.key')
def one(c,word):
    try:
        c=ctx.wrap_socket(c,server_side=True); c.recv(4096)
        c.sendall(('HTTP/1.1 200 OK\\r\\nContent-Type: text/html\\r\\nContent-Length: %%d\\r\\nConnection: close\\r\\n\\r\\n%%s'%%(len(word),word)).encode()); c.close()
    except Exception: pass
def serve(a,f,word):
    s=socket.socket(f); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((a,443)); s.listen(50)
    while True:
        c,_=s.accept(); threading.Thread(target=one,args=(c,word),daemon=True).start()
def plain(a):
    "pages over HTTP, after each of which the site ends the connection"
    def one(c):
        try: c.recv(4096); c.sendall(b'HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\nConnection: close\\r\\n\\r\\nok'); c.shutdown(1); c.recv(1); c.close()
        except Exception: pass
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((a,80)); s.listen(200)
    while True:
        c,_=s.accept(); threading.Thread(target=one,args=(c,),daemon=True).start()
def echo(a,ports):
    "answers what comes to each of many ports over UDP"
    import resource,select
    resource.setrlimit(resource.RLIMIT_NOFILE,(4096,resource.getrlimit(resource.RLIMIT_NOFILE)[1])); e=select.epoll(); all={}
    for p in ports:
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((a,p)); all[s.fileno()]=s; e.register(s,select.EPOLLIN)
    while True:
        for fd,_ in e.poll():
            d,frm=all[fd].recvfrom(2048); all[fd].sendto(b're:'+d,frm)
for n,(a,b) in %r.items():
    for x,f,w in ((a,socket.AF_INET,'four'),(b,socket.AF_INET6,'six')): threading.Thread(target=serve,args=(x,f,'the page over '+w)).start()
    threading.Thread(target=plain,args=(a,)).start()
threading.Thread(target=echo,args=('203.0.113.20',range(10000,11300))).start()
for a,b in %r:
    for x,f in ((a,socket.AF_INET),(b,socket.AF_INET6)): threading.Thread(target=serve,args=(x,f,'')).start()
'''%(SITES,ALWAYS)
# one that tries IPv6 first by itself, whatever order the system gives
FIRST6='''
import socket,ssl,sys,time
ctx=ssl._create_unverified_context()
for _ in range(int(sys.argv[2])):
    t=time.time()
    try:
        for f,_,_,_,a in sorted(socket.getaddrinfo(sys.argv[1],443,type=socket.SOCK_STREAM),key=lambda i:i[0]!=socket.AF_INET6):
            s=socket.socket(f); s.settimeout(10)
            try: s.connect(a)
            except OSError: continue
            s=ctx.wrap_socket(s,server_hostname=sys.argv[1]); s.sendall(('GET / HTTP/1.1\\r\\nHost: %s\\r\\n\\r\\n'%sys.argv[1]).encode()); got=b''
            while True:
                b=s.recv(4096)
                if not b: break
                got+=b
            break
        r=got.decode().split('\\r\\n\\r\\n')[1]
    except Exception as e: r=type(e).__name__
    print('%.3f %s'%(time.time()-t,r),flush=True)
'''
ASK='''
import socket,sys
for n in sys.argv[1:]:
    for f,w in ((socket.AF_INET,'A'),(socket.AF_INET6,'AAAA')):
        try: r=sorted({i[4][0] for i in socket.getaddrinfo(n,443,f,socket.SOCK_STREAM)})
        except socket.gaierror as e: r='none'
        print('      %-18s %-5s %s'%(n,w,r))
'''
# many names and many connections one after another, each from a port of its own: what takes long is shown
STRESS='''
import os,socket,struct,sys,time
kind,name,at,n=sys.argv[1],sys.argv[2],sys.argv[3],int(sys.argv[4]); slow=[]; lost=0; began=time.time()
for i in range(n):
    t=time.time()
    if kind=='name':
        typ=(1,28,65)[i%%3]; q=struct.pack('>HHHHHH',i%%65536,0x100,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+struct.pack('>BHH',0,typ,1)
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.connect((at,53)); who=s.getsockname()
        try: s.send(q); s.recv(4096)
        except OSError: lost+=1
    else:
        s=socket.socket(socket.AF_INET6 if ':' in at else socket.AF_INET); s.settimeout(16)
        try: s.connect((at,443)); who=s.getsockname()
        except OSError: lost+=1
    took=time.time()-t; s.close()
    if took>.15: slow.append('%%.2f s at %%.3f (number %%d, port %%d)'%%(took,t,i,who[1]))
print('   %%-5s %%-18s %%-16s %%d in %%.1f s, %%d lost, slow: %%d %%s'%%(kind,name,at,n,time.time()-began,lost,len(slow),'; '.join(slow[:12])),flush=True)
'''.replace('%%','%')
# pages over HTTP one after another, each connection from whatever port the system gives
REUSE='''
import socket,sys,time
name,at,n=sys.argv[1],sys.argv[2],int(sys.argv[3]); slow=lost=0; worst=0; seen={}; again=0; began=time.time()
for i in range(n):
    t=time.time(); s=socket.socket(); s.settimeout(3)
    try:
        s.connect((at,80)); p=s.getsockname()[1]; again+=t-seen.get(p,-99)<60; seen[p]=t
        s.sendall(('GET / HTTP/1.1\\r\\nHost: %s\\r\\n\\r\\n'%name).encode()); b=b''
        while True:
            x=s.recv(4096)
            if not x: break
            b+=x
        if not b.endswith(b'ok'): lost+=1
    except OSError: lost+=1
    took=time.time()-t; s.close(); worst=max(worst,took); slow+=took>.5
print('   %-18s %d pages over HTTP in %.0f s: %d not within 3 s, %d over half a second, the worst %.2f s; %d from a port used within the last minute'%(name,n,time.time()-began,lost,slow,worst,again),flush=True)
'''.replace('%%','%')
# datagrams to very many destinations at once, and what else is asked then
FLOOD='''
import resource,socket,sys,time
resource.setrlimit(resource.RLIMIT_NOFILE,(4096,resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
n=int(sys.argv[1]); all=[]; began=time.time()
def udp(port,within):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(within); s.connect(('203.0.113.20',port)); t=time.time()
    try: s.send(b'x'); ok=s.recv(100)==b're:x'
    except OSError: ok=False
    return s,ok,time.time()-t
def page():
    s=socket.socket(); s.settimeout(5); t=time.time()
    try: s.connect(('203.0.113.20',80)); s.sendall(b'GET / HTTP/1.1\\r\\nHost: far.test\\r\\n\\r\\n'); ok=b'ok' in s.recv(4096)+s.recv(4096)
    except OSError: ok=False
    s.close(); return ok,time.time()-t
def name(i):
    q=bytes([i>>8,i&255])+b'\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\3far\\4test\\0\\0\\1\\0\\1'
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.connect(('203.0.113.54',53)); s.send(q)
    try: ok=len(s.recv(600))>40
    except OSError: ok=False
    s.close(); return ok
for i in range(n):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setblocking(False); s.connect(('203.0.113.20',10000+i)); s.send(b'x'); all.append(s); time.sleep(2/n)
time.sleep(1); got=0
for s in all:
    try: got+=s.recv(100)==b're:x'
    except OSError: pass
p=[page() for _ in range(5)]; u=[udp(11250+i,3)[1:] for i in range(5)]; d=[name(i) for i in range(5)]
print('   %d destinations in %.0f s, %d answered; then %d of 5 pages (the slowest %.2f s), %d of 5 other destinations, %d of 5 names'%(n,2,got,sum(a for a,_ in p),max(b for _,b in p),sum(a for a,_ in u),sum(d)),flush=True)
'''.replace('%%','%')
def clean():
    for n in ('nclient','nserver','nmid'):
        for x in sh('ip','netns','pids',n,check=False).stdout.split():
            try: os.kill(int(x),9)
            except Exception: pass
        sh('ip','netns','del',n,check=False)
def main(version):
    clean(); d='/tmp/six-'+version; shutil.rmtree(d,ignore_errors=True); os.makedirs(d); os.makedirs('/etc/netns/nclient',exist_ok=True)
    sh('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','3','-subj','/CN=site.inside.test','-keyout',d+'/web.key','-out',d+'/web.crt')
    sh('ip','netns','add','nclient'); sh('ip','netns','add','nserver')
    C=['ip','netns','exec','nclient']; S=['ip','netns','exec','nserver']
    for i in (0,1):
        sh('ip','link','add','nvc%d'%i,'netns','nclient','type','veth','peer','name','nvs%d'%i,'netns','nserver')
        sh(*S,'ip','addr','add','10.7%d.0.1/24'%(7+i),'dev','nvs%d'%i); sh(*S,'ip','link','set','nvs%d'%i,'up')
        sh(*C,'ip','addr','add','10.7%d.0.2/24'%(7+i),'dev','nvc%d'%i)
    sh(*S,'ip','addr','add','2001:db8:77::1/64','dev','nvs0','nodad')
    sh(*S,'ip','link','set','lo','up'); sh(*C,'ip','link','set','lo','up')
    for a in ['198.51.100.9','203.0.113.53','203.0.113.54']+[x[0] for x in list(SITES.values())+list(ALWAYS)]: sh(*S,'ip','addr','add',a+'/32','dev','lo')
    for x in list(SITES.values())+list(ALWAYS): sh(*S,'ip','addr','add',x[1]+'/128','dev','lo','nodad')
    # the program's server has a machine of its own, behind the sites'
    sh('ip','netns','add','nmid'); M=['ip','netns','exec','nmid']
    sh('ip','link','add','nvm0','netns','nmid','type','veth','peer','name','nvr0','netns','nserver')
    sh(*S,'ip','addr','add','10.79.0.1/24','dev','nvr0'); sh(*S,'ip','link','set','nvr0','up'); sh(*S,'sysctl','-qw','net.ipv4.ip_forward=1'); sh(*S,'ip','route','add','198.51.100.1/32','via','10.79.0.2')
    if SERVER6=='docker': sh(*M,'sysctl','-qw','net.ipv6.conf.all.disable_ipv6=1')
    sh(*M,'ip','link','set','lo','up'); sh(*M,'ip','addr','add','10.79.0.2/24','dev','nvm0'); sh(*M,'ip','link','set','nvm0','up'); sh(*M,'ip','addr','add','198.51.100.1/32','dev','lo'); sh(*M,'ip','route','add','default','via','10.79.0.1')
    if SERVER6 in ('has','dead'):
        sh(*S,'ip','addr','add','2001:db8:79::1/64','dev','nvr0','nodad'); sh(*M,'ip','addr','add','2001:db8:79::2/64','dev','nvm0','nodad'); sh(*M,'ip','-6','route','add','default','via','2001:db8:79::1')
    if SERVER6=='dead': sh(*S,'ip6tables','-I','INPUT','-i','nvr0','-p','tcp','-j','DROP')
    def on(i):
        "the machine is on network i from now on: wifi (0), which has IPv6 too, or mobile (1), which has not"
        sh(*C,'ip','link','set','nvc%d'%(1-i),'down'); sh(*C,'ip','link','set','nvc%d'%i,'up')
        sh(*C,'ip','route','replace','default','via','10.7%d.0.1'%(7+i))
        if i==0:
            sh(*C,'ip','addr','replace','2001:db8:77::2/64','dev','nvc0','nodad'); sh(*C,'ip','-6','route','replace','default','via','2001:db8:77::1','dev','nvc0')
        open('/etc/netns/nclient/resolv.conf','w').write('nameserver 203.0.113.5%d\n'%(3+i))
    on(0); procs=[]
    def go(name,cmd):
        f=open(d+'/'+name+'.log','w'); p=subprocess.Popen(cmd,stdout=f,stderr=f); procs.append(p); return p
    go('wifi',[*S,'python3','-c',RESOLVER,'203.0.113.53','network']); go('mobile',[*S,'python3','-c',RESOLVER,'203.0.113.54','network'])
    go('outside',[*S,'python3','-c',RESOLVER,'198.51.100.9','outside']); go('web',[*S,'python3','-c',WEB,d+'/web'])
    key=d+'/key'; sh(B+'tunnelserver','-keygen','-key',key)
    go('server',[*M,B+'tunnelserver','-zone','t.example','-key',key,'-listen','198.51.100.1:5399'])
    link=sh(B+'zzlink',sh(B+'tunnelserver','-zone','t.example','-key',key,'-link','198.51.100.1:5399').stdout.strip()).stdout.strip()
    novra=B+'novra-'+version; store=d+'/store'; run=lambda *a: sh(novra,*a).stdout.strip()
    pid=run('profile','add','-dir',store,link)
    for k,v in (('socks5.listen','127.0.0.1:1080'),('health.targets','198.51.100.9:53'),('tun.enabled','true'),('tun.name','novranm0'),('tun.dns','tcp://198.51.100.9'),
                ('routing.rules','[{"domain_suffix":["inside.test"],"action":"direct"},{"ip":["203.0.113.11/32","2001:db8:11::/48"],"action":"direct"}]')): run('settings','set','-dir',store,k,v)
    # where systemd answers for names the program reads the network's resolvers from its file: not that of the machine around
    SYSTEMD='/run/systemd/resolve/resolv.conf'
    go('client',[*C,'sh','-c','if [ -e %s ]; then mount --bind /etc/netns/nclient/resolv.conf %s; fi; exec "$@"'%(SYSTEMD,SYSTEMD),'-',novra,'connect','-dir',store,'-v',pid]); t=time.time(); read=lambda: open(d+'/client.log').read()
    while 'msg=connected' not in read():
        if time.time()-t>40: print(read()[-3000:]); clean(); sys.exit('not connected')
        time.sleep(.1)
    time.sleep(1); print('\n===== %s: connected after %.1f s'%(version,time.time()-t-1),flush=True)
    def curl(n,*x):
        p=sh(*C,'curl','-sk','-m','15','-w',' %{time_total}',*x,'https://%s/'%n,check=False); out=p.stdout.rsplit(' ',1)
        return float(out[1]),out[0] or 'curl %d'%p.returncode
    def chrome(n,i):
        t=time.time()
        p=sh(*C,'google-chrome','--headless=new','--no-sandbox','--disable-gpu','--no-first-run','--ignore-certificate-errors','--disable-background-networking','--user-data-dir=%s/c-%s-%d-%d'%(d,n,i,int(t)),'--timeout=12000','--dump-dom','https://%s/'%n,check=False,timeout=60)
        took=time.time()-t; m=re.search('the page over (four|six)',p.stdout) or re.search('ERR_[A-Z_]+',p.stdout+p.stderr)
        if not m: print('      Chrome showed nothing of %s after %.1f s, and ended with %d:'%(n,took,p.returncode),repr(p.stdout[-200:]),repr(p.stderr[-900:]),'\n      the program said meanwhile:',[l[l.index('level='):][:200] for l in read().splitlines()[-12:] if 'level=' in l],flush=True)
        return took,m[0] if m else 'nothing'
    def say(where,who,n,got):
        ok=[t for t,r in got if r.startswith('the page')]; bad={}
        for _,r in got:
            if not r.startswith('the page'): bad[r]=bad.get(r,0)+1
        print('   %-7s %-24s %-22s %2d of %2d came (%d over IPv6)%s%s'%(where,who,WHAT[n],len(ok),len(got),sum(r.endswith('six') for _,r in got),'  median %4.0f ms, worst %4.0f'%(1000*statistics.median(ok),1000*max(ok)) if ok else '','  '+', '.join('%s ×%d'%x for x in bad.items()) if bad else ''),flush=True)
    def pages(where):
        print('   %s: the addresses applications are given'%where); print(sh(*C,'python3','-c',ASK,*SITES).stdout,end='')
        for n in SITES:
            say(where,'curl',n,[curl(n) for _ in range(20)])
            say(where,'one that tries 6 first',n,[(float(l.split(' ',1)[0]),l.split(' ',1)[1]) for l in sh(*C,'python3','-c',FIRST6,n,'20').stdout.splitlines()])
            say(where,'Chrome',n,[chrome(n,i) for i in range(int(os.environ.get('CHROME','6')))])
            say(where,'an IPv6 address it kept',n,[curl(n,'--resolve','%s:443:[%s]'%(n,SITES[n][1])) for _ in range(10)])
    def over(where,i):
        "an application that asks anew for each page, and one that keeps the IPv6 address, over the change"
        kept={n:['--resolve','%s:443:[%s]'%(n,SITES[n][1])] for n in SITES}; n='site.inside.test'
        on(i); t=time.time(); got={'asks':[],'keeps':[]}
        while time.time()-t<4:
            for w,x in (('asks',[]),('keeps',kept[n])):
                at=time.time()-t; got[w].append((at,curl(n,*x)[1].replace('the page over ','')))
            time.sleep(.1)
        for w in got:
            runs=[]
            for at,r in got[w]:
                if not runs or runs[-1][1]!=r: runs.append([at,r,0])
                runs[-1][2]+=1
            print('   from then on %s, one that %-5s: %s'%(where,w,', '.join('%s ×%d from %.1f s'%(r,k,at) for at,r,k in runs)),flush=True)
    if sh(*C,'python3','-c','import socket; socket.gethostbyname("site.inside.test")',check=False).returncode: print('the network\'s resolver is not asked:',sh('ls','-la','/etc/resolv.conf',check=False).stdout,sh(*C,'cat','/etc/resolv.conf',check=False).stdout); clean(); sys.exit(1)
    if os.environ.get('STRESS'):
        "nothing but names and connections, and for what took long the packets on the device"
        k=int(os.environ['STRESS'])
        for where,i in (('wifi',0),('mobile',1)):
            on(i); time.sleep(3); print('  ',where)
            for n in SITES:
                time.sleep(31) # names count for half a minute among the flows there may be at once
                print(sh(*C,'python3','-c',STRESS,'name',n,'203.0.113.5%d'%(3+i),'1200').stdout,end='',flush=True)
                for at in SITES[n]:
                    dump=d+'/dump'; td=subprocess.Popen([*C,'tcpdump','-i','novranm0','-n','-tt','-l','-s','100','tcp port 443'],stdout=open(dump,'w'),stderr=subprocess.DEVNULL); time.sleep(1)
                    out=sh(*C,'python3','-c',STRESS,'conn',n,at,str(k)).stdout; time.sleep(.5); td.terminate(); td.wait(); print(out,end='',flush=True)
                    for port in re.findall(r'port (\d+)',out)[:2]:
                        for l in [l for l in open(dump).read().splitlines() if '.%s '%port in l or '.%s:'%port in l][:14]: print('        ',l[:170],flush=True)
        for l in read().splitlines():
            if 'level=WARN' in l or 'level=ERROR' in l: print('  ',l[l.index('level='):][:230])
        for p in procs: p.terminate()
        clean(); return
    if os.environ.get('FRESH'):
        "the first pages after connecting, of the site that goes through the tunnel"
        for i in range(int(os.environ['FRESH'])): print('   page %d of the one through the tunnel: %.1f s, %s'%((i+1,)+chrome('far.test',i)),flush=True)
        for l in read().splitlines():
            if 'IPv6' in l: print('  ',l[l.index('level='):][:200])
        for p in procs: p.terminate()
        clean(); return
    if os.environ.get('REUSE'):
        on(1); time.sleep(3)
        for n in ('site.inside.test','far.test'): print(sh(*C,'python3','-c',REUSE,n,SITES[n][0],os.environ['REUSE']).stdout,end='',flush=True)
        for p in procs: p.terminate()
        clean(); return
    if os.environ.get('FLOOD'):
        on(1); time.sleep(3); print(sh(*C,'python3','-c',FLOOD,os.environ['FLOOD']).stdout,end='',flush=True)
        for p in procs: p.terminate()
        clean(); return
    if os.environ.get('PAGES'):
        "pages in Chrome one after another, and how many flows of datagrams they make"
        on(1); time.sleep(3); dump=d+'/dump'; t0=time.time()
        procs.append(subprocess.Popen([*C,'tcpdump','-i','novranm0','-n','-tt','-l','-s','120','udp'],stdout=open(dump,'w'),stderr=subprocess.DEVNULL)); time.sleep(1); got=[]
        for i in range(int(os.environ['PAGES'])):
            at=time.time()-t0; took,r=chrome(list(SITES)[i%3],i); got.append((at,took,r))
        slow=[(a,b,r) for a,b,r in got if b>1.5 or not r.startswith('the page')]
        print('   %d pages in %.0f s, %d of them slow or not at all: %s'%(len(got),time.time()-t0,len(slow),'; '.join('at %.0f s %.1f s %s'%(a,b,'' if r.startswith('the page') else r) for a,b,r in slow[:30])))
        first={}; names={}
        for l in open(dump).read().splitlines():
            m=re.match(r'(\d+\.\d+) IP6? (\S+)\.(\d+) > (\S+)\.(\d+): ',l)
            if m and not m[2].startswith('203.0.113.'):
                first.setdefault((m[2],m[3],m[4],m[5]),float(m[1])-t0)
                q=re.search(r'(A|AAAA|HTTPS|Type65)\? (\S+?)\.? \(',l)
                if q: names[q[2]]=names.get(q[2],0)+1
        born=sorted(first.values()); top=max((sum(1 for y in born if x-30<y<=x) for x in born),default=0)
        print('   flows of datagrams: %d, %.1f a page; the most within 30 s: %d; of names: %s'%(len(born),len(born)/len(got),top,sorted(names.items(),key=lambda x:-x[1])[:6]),flush=True)
        for p in procs: p.terminate()
        clean(); return
    if os.environ.get('WATCH'):
        "the change from one network to the other and back, and for a page that took long the packets on the device and what the program said"
        on(0); time.sleep(3); dump=d+'/dump'; slow=0; seen=0
        procs.append(subprocess.Popen([*C,'tcpdump','-i','any','-n','-tt','-l','-s','100','tcp port 443 or icmp6 or icmp'],stdout=open(dump,'w'),stderr=subprocess.DEVNULL)); time.sleep(1)
        for r in range(int(os.environ['WATCH'])):
            i=1-r%2; on(i); t0=time.time(); print('   round %d, %s'%(r,('wifi','mobile')[i]),end=' ',flush=True); bad=[]
            while time.time()-t0<4:
                for x in (['--resolve','site.inside.test:443:[%s]'%SITES['site.inside.test'][1]],[]):
                    at=time.time(); took,got=curl('site.inside.test','-o','/dev/null',*x); seen+=1
                    if time.time()-at>.18: bad.append((at,time.time(),'keeps' if x else 'asks'))
                time.sleep(.05)
            print(len(bad),'slow',flush=True); slow+=len(bad); time.sleep(.3)
            for a,b,who in bad[:3]:
                print('      %s: %.2f s, begun %.3f, %.2f s after the change'%(who,b-a,a,a-t0))
                for l in open(dump).read().splitlines():
                    if re.match(r'\d+\.\d+ ',l) and a-.02<=float(l.split()[0])<=b+.02: print('         ',l[:200])
                for l in read().splitlines():
                    m=re.match(r'time=(\S+) ',l)
                    if m:
                        import datetime
                        w=datetime.datetime.fromisoformat(m[1]).timestamp()
                        if a-.3<=w<=b+.02: print('          the program, %.3f:'%w,l[l.index('level='):][:220])
        print('   %d pages, %d slow'%(seen,slow))
        for p in procs: p.terminate()
        clean(); return
    pages('wifi'); over('on mobile',1); pages('mobile'); over('on wifi',0)
    for _ in range(int(os.environ.get('CHANGES','0'))): over('on mobile',1); over('on wifi',0)
    for l in read().splitlines():
        if 'level=WARN' in l or 'level=ERROR' in l: print('  ',l[l.index('level='):][:230])
    for p in procs: p.terminate()
    clean()
for v in VERSIONS: main(v)
