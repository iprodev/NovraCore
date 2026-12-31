#!/usr/bin/env python3
"""The real program on a Mac whose interface goes down and comes back, as Wi-Fi does."""
import os,re,shutil,signal,subprocess,sys,threading,time
B=sys.argv[1]; VERSIONS=sys.argv[2:]; OURS='198.18.110.2'
seen={OURS:'OURS','1.1.1.1':'1.1.1.1','127.0.0.1':'LO'}
def mask(s):
    s=re.sub(r'\b\d+\.\d+\.\d+\.\d+\b',lambda m:seen.setdefault(m[0],'IP%d'%len(seen)),s)
    return re.sub(r'\b[0-9a-fA-F]{0,4}:[0-9a-fA-F:]{3,}(%\w+)?',lambda m:seen.setdefault(m[0],'SIX%d'%len(seen)),s)
def sh(*a,inp=None,check=False,timeout=40):
    try: p=subprocess.run(a,input=inp,capture_output=True,text=True,timeout=timeout)
    except subprocess.TimeoutExpired: return 'timeout'
    if check and p.returncode: sys.exit('%s: %s%s'%(' '.join(a),p.stdout,p.stderr))
    return p.stdout+p.stderr
def scutil(*lines): return sh('scutil',inp='\n'.join(('open',)+lines+('quit','')))
iface=re.search(r'PrimaryInterface : (\S+)',scutil('show State:/Network/Global/IPv4'))[1]
T0=time.time()
def say(*a): print('%7.1f'%(time.time()-T0),mask(' '.join(map(str,a))),flush=True)
def routes(why):
    say(why)
    for l in sh('netstat','-rn','-f','inet').splitlines():
        if re.match(r'(default|0/1|128\.0/1|198\.18)',l): print('           ',mask(l))
    print(flush=True)
def bound(): # a socket bound to the interface, as the engine's are
    t=time.time(); p=subprocess.run(['nc','-b',iface,'-z','-G','4','1.1.1.1','443'],capture_output=True,text=True)
    return 'reaches it in %.2f s'%(time.time()-t) if p.returncode==0 else 'does not (%s)'%(p.stderr.strip()[-80:] or p.returncode)
def dig(n): 
    t=time.time(); s=sh('dig','+time=12','+tries=1','@'+OURS,n,'A'); st=re.search(r'status: (\w+)',s)
    return '%s %s %.2f s'%(n,st[1] if st else 'none',time.time()-t)
def page(u='https://www.cloudflare.com/cdn-cgi/trace'):
    def one(u,what):
        t=time.time(); p=subprocess.run(['curl','-s','-o','/dev/null','-w','%{http_code}','-m','12','--noproxy','*',u],capture_output=True,text=True)
        return '%s: %s (curl %d) %.2f s'%(what,p.stdout,p.returncode,time.time()-t)
    return 'PAGES  '+one(u,'through the tunnel')+'   '+one('http://www.example.com/','of a site that goes directly')
def leak(why):
    file=[l.split()[1] for l in open('/etc/resolv.conf') if l.startswith('nameserver')] if os.path.exists('/etc/resolv.conf') else None
    say('RESOLVERS of the system,',why+':',file)
NAMES=iter(['www.example.com','www.example.net','example.com','example.org','www.iana.org','a.iana-servers.net','data.iana.org','b.iana-servers.net','c.iana-servers.net','rdap.iana.org','example.net','ns.iana-servers.net']*9)
for v in VERSIONS:
    d='/tmp/nvdown-'+v; shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
    sh(B+'/tunnelserver','-keygen','-key',d+'/key',check=True)
    def go(n,*cmd):
        f=open('%s/%s.log'%(d,n),'w'); return subprocess.Popen(cmd,stdout=f,stderr=f)
    server=go('server',B+'/tunnelserver','-zone','t.example','-key',d+'/key','-listen','127.0.0.1:5399','-bind')
    link=sh(B+'/zzlink',sh(B+'/tunnelserver','-zone','t.example','-key',d+'/key','-link','127.0.0.1:5399',check=True).strip(),check=True).strip()
    novra=B+'/novra-'+v; pid=sh(novra,'profile','add','-dir',d+'/store',link,check=True).strip()
    for k,x in (('socks5.listen','127.0.0.1:1080'),('health.targets','1.1.1.1:443'),('tun.enabled','true'),
                ('routing.rules','[{"domain_suffix":["example.com","example.net","example.org","iana.org","iana-servers.net"],"action":"direct"}]')): sh(novra,'settings','set','-dir',d+'/store',k,x,check=True)
    print('\n=====',v); routes('before the program')
    client=go('client',novra,'connect','-dir',d+'/store','-v',pid); t=time.time()
    read=lambda: open(d+'/client.log').read()
    while 'msg=connected' not in read() and time.time()-t<60 and client.poll() is None: time.sleep(.1)
    say('connected' if 'msg=connected' in read() else 'NOT CONNECTED'); time.sleep(2)
    routes('with the device up'); say('bound to',iface,bound()); say(dig(next(NAMES))); say(page())
    for turn in (1,2):
        sh('ifconfig',iface,'down'); say('DOWN',turn); time.sleep(4); routes('while it is down'); say(dig(next(NAMES)))
        sh('ifconfig',iface,'up'); say('UP',turn)
        for _ in range(60):
            if re.search(r'^default\s.*\s%s\s'%iface,sh('netstat','-rn','-f','inet'),re.M): break
            time.sleep(.5)
        routes('it has its route again'); 
        for wait in (0,3,6,10):
            time.sleep(wait); say('bound to',iface,bound()); say(dig(next(NAMES))); say(page())
        routes('and later')
    # A service that was not there when the device was opened, as of an adapter plugged in for the first time.
    leak('with the device up')
    port=re.search(r'Hardware Port: (.+)\nDevice: %s'%iface,sh('networksetup','-listallhardwareports'))[1]
    say('a new service on',port,sh('networksetup','-createnetworkservice','Extra',port).strip())
    others=[l for l in sh('networksetup','-listallnetworkservices').splitlines()[1:] if l!='Extra']
    say('it is put first',sh('networksetup','-ordernetworkservices','Extra',*others).strip())
    for w in (3,7,10): time.sleep(w); leak('%d s after a new service came'%w); say(dig(next(NAMES))); say(page())
    say('the primary service:',re.sub(r'[0-9A-F]{8}-[0-9A-F-]{27}','UUID',' '.join(scutil('show State:/Network/Global/IPv4').split())))
    say(sh('networksetup','-getdnsservers','Extra').strip())
    say('and away',sh('networksetup','-removenetworkservice','Extra').strip()); time.sleep(6); leak('once it is gone')
    print(mask('\n'.join('    '+l[l.index('level='):][:210] for l in read().splitlines() if 'level=' in l and not re.search('_dns|stream|a name was not',l) and re.search('level=(WARN|INFO)|others now|do not answer',l))[-6000:]))
    client.send_signal(signal.SIGINT)
    try: client.wait(20)
    except Exception: client.kill()
    server.kill(); time.sleep(2); routes('after it')
