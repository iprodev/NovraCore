#!/usr/bin/env python3
"""The real program on a Mac's real tunnel device, while the Mac goes to a network with another
resolver, where the first network's is out of reach, and back."""
import os,re,shutil,signal,subprocess,sys,threading,time
B=sys.argv[1]; VERSIONS=sys.argv[2:]
NEW='8.8.8.8'; OURS='198.18.110.2'
def sh(*a,inp=None,check=False):
    p=subprocess.run(a,input=inp,capture_output=True,text=True)
    if check and p.returncode: sys.exit('%s: %s%s'%(' '.join(a),p.stdout,p.stderr))
    return p.stdout+p.stderr
def scutil(*lines): return sh('scutil',inp='\n'.join(('open',)+lines+('quit','')))
service=re.search(r'PrimaryService : (\S+)',scutil('show State:/Network/Global/IPv4'))[1]
name=re.search(r'UserDefinedName : (.+)',scutil('show Setup:/Network/Service/'+service))[1]
KEY='State:/Network/Service/%s/DNS'%service
OLD=re.search(r'0 : (\S+)',scutil('show '+KEY))[1]
def gives(server): print(scutil('d.init','d.add ServerAddresses * '+server,'set '+KEY),end='')
def network(first):
    if first: sh('pfctl','-d'); gives(OLD)
    else:
        print(' '.join(l for l in sh('pfctl','-ef','-',inp='block drop quick proto { udp tcp } from any to %s port 53\n'%OLD).splitlines() if 'enabled' in l))
        gives(NEW)
NAMES=iter(['www.example.com','www.example.net','example.com','example.org','www.iana.org','a.iana-servers.net','data.iana.org','b.iana-servers.net','c.iana-servers.net','rdap.iana.org','example.net','ns.iana-servers.net']*9)
def look(where):
    out=[]
    def ask(n):
        t=time.time(); s=sh('dig','+time=15','+tries=1','@'+OURS,n,'A')
        st=re.search(r'status: (\w+)',s); answers=len(re.findall(r'^\S+\s+\d+\s+IN\s+(?:A|CNAME)\s',s,re.M))
        out.append('%-22s %-9s %d answers  %5.2f s'%(n,st[1] if st else 'none',answers,time.time()-t))
    ts=[threading.Thread(target=ask,args=(next(NAMES),)) for _ in range(2)]
    [t.start() for t in ts]; [t.join() for t in ts]
    n=next(NAMES); t=time.time()
    s=subprocess.run(['curl','-s','-o','/dev/null','-w','%{http_code}','-m','25','--socks5-hostname','127.0.0.1:1080','http://%s/'%('example.org' if 'iana' in n else n)],capture_output=True,text=True)
    out.append('%-22s %-9s %5.2f s (curl %d)'%('page through the proxy',s.stdout,time.time()-t,s.returncode))
    print('  '+where); [print('    '+l) for l in out]; sys.stdout.flush()
for v in VERSIONS:
    d='/tmp/nvreal-'+v; shutil.rmtree(d,ignore_errors=True); os.makedirs(d); network(True); time.sleep(1)
    sh(B+'/tunnelserver','-keygen','-key',d+'/key',check=True)
    logs=[]
    def go(n,*cmd):
        f=open('%s/%s.log'%(d,n),'w'); return subprocess.Popen(cmd,stdout=f,stderr=f)
    server=go('server',B+'/tunnelserver','-zone','t.example','-key',d+'/key','-listen','127.0.0.1:5399','-bind')
    link=sh(B+'/zzlink',sh(B+'/tunnelserver','-zone','t.example','-key',d+'/key','-link','127.0.0.1:5399',check=True).strip(),check=True).strip()
    novra=B+'/novra-'+v; pid=sh(novra,'profile','add','-dir',d+'/store',link,check=True).strip()
    for k,x in (('socks5.listen','127.0.0.1:1080'),('health.targets','1.1.1.1:443'),('tun.enabled','true'),
                ('routing.rules','[{"domain_suffix":["example.com","example.net","example.org","iana.org","iana-servers.net"],"action":"direct"}]')): sh(novra,'settings','set','-dir',d+'/store',k,x,check=True)
    client=go('client',novra,'connect','-dir',d+'/store','-v',pid); t=time.time()
    read=lambda: open(d+'/client.log').read()
    while 'msg=connected' not in read():
        if time.time()-t>60 or client.poll() is not None: print(read()[-3000:]); print(open(d+'/server.log').read()[-1500:]); client.kill(); server.kill(); break
        time.sleep(.1)
    else:
        print('== %s: connected after %.1f s'%(v,time.time()-t)); time.sleep(2)
        look('on the first network')
        network(False); time.sleep(4)
        look('on another network'); look('on another network, again')
        network(True); time.sleep(4)
        look('back on the first')
        for l in read().splitlines():
            if 'component=dns' in l and ('others now' in l or 'do not answer' in l or 'not resolved' in l): print('   ',l[l.index('level='):][:200])
        client.send_signal(signal.SIGINT)
        try: client.wait(20)
        except Exception: client.kill()
        server.kill(); time.sleep(2)
        print('  set on the service after it:',' '.join(sh('networksetup','-getdnsservers',name).split()))
network(True)
