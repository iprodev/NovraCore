#!/usr/bin/env python3
"""The real program on Windows' real tunnel device, while the machine goes to a network with another
resolver, and while its adapter is turned off and on again. Addresses are shown as names given in turn."""
import os,re,shutil,signal,socket,struct,subprocess,sys,threading,time
B=sys.argv[1]; VERSIONS=sys.argv[2:]; OURS='198.18.110.2'; NEW='8.8.8.8'
seen={OURS:'OURS',NEW:'NEW','1.1.1.1':'1.1.1.1','127.0.0.1':'LO','0.0.0.0':'0.0.0.0','128.0.0.0':'128.0.0.0'}
def mask(s):
    s=re.sub(r'\b\d+\.\d+\.\d+\.\d+\b',lambda m:seen.setdefault(m[0],'IP%d'%len(seen)),s)
    return re.sub(r'\b[0-9a-fA-F]{0,4}:[0-9a-fA-F:]{3,}(%\w+)?',lambda m:seen.setdefault(m[0],'SIX%d'%len(seen)),s)
def sh(*a,check=False,timeout=90):
    try: p=subprocess.run(a,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=timeout)
    except subprocess.TimeoutExpired: return 'timeout'
    if check and p.returncode: sys.exit('%s: %s%s'%(' '.join(a),p.stdout,p.stderr))
    return (p.stdout+p.stderr).strip()
def ps(c): return sh('powershell','-NoProfile','-NonInteractive','-Command',c)
T0=time.time()
def say(*a): print('%7.1f'%(time.time()-T0),mask(' '.join(map(str,a))),flush=True)
alias=ps("(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1).InterfaceAlias")
old=ps("(Get-DnsClientServerAddress -InterfaceAlias '%s' -AddressFamily IPv4).ServerAddresses -join ','"%alias).split(',')
say('the adapter:',alias,'its resolvers:',old)
def routes(why): say(why); print(mask('\n'.join('            '+l for l in ps("Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1' } | ForEach-Object { '{0} {1} {2} {3}' -f $_.DestinationPrefix,$_.NextHop,$_.ifIndex,$_.InterfaceAlias }").splitlines())),flush=True)
def network(first):
    if first:
        ps("Remove-NetFirewallRule -DisplayName nvold -ErrorAction SilentlyContinue; Set-DnsClientServerAddress -InterfaceAlias '%s' -ResetServerAddresses"%alias)
    else:
        say(ps("New-NetFirewallRule -DisplayName nvold -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress %s | Out-Null; Set-DnsClientServerAddress -InterfaceAlias '%s' -ServerAddresses %s"%(','.join(old),alias,NEW)) or 'another resolver, and the first out of reach')
NAMES=iter(['www.example.com','www.example.net','example.com','example.org','www.iana.org','a.iana-servers.net','data.iana.org','b.iana-servers.net','c.iana-servers.net','rdap.iana.org','example.net','ns.iana-servers.net']*9)
def dig(n):
    q=struct.pack('>HHHHHH',7,0x100,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in n.split('.'))+b'\0\0\1\0\1'
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(13); t=time.time()
    try: s.sendto(q,(OURS,53)); a=s.recv(4096); r='code %d, %d answers'%(a[3]&15,struct.unpack('>H',a[6:8])[0])
    except Exception as e: r=type(e).__name__
    finally: s.close()
    return '%s: %s %.2f s'%(n,r,time.time()-t)
def page():
    def one(u,what,*x):
        t=time.time(); p=subprocess.run(['curl.exe','-s','-o','NUL','-w','%{http_code}','-m','12',*x,u],capture_output=True,text=True)
        return '%s: %s (curl %d) %.2f s'%(what,p.stdout,p.returncode,time.time()-t)
    n=next(NAMES)
    return 'PAGES  '+one('https://www.cloudflare.com/cdn-cgi/trace','through the tunnel','--noproxy','*')+'   '+one('http://www.example.com/','direct','--noproxy','*')+'   '+one('http://example.org/','direct, by the proxy','--socks5-hostname','127.0.0.1:1080')
def look(where): say(where+': ',dig(next(NAMES)),'  ',dig(next(NAMES))); say('   ',page())
for v in VERSIONS:
    d=os.path.join(os.environ.get('RUNNER_TEMP','.'),'nv-'+v); shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
    ts=os.path.join(B,'tunnelserver.exe'); novra=os.path.join(B,v,'novra.exe'); key=os.path.join(d,'key'); store=os.path.join(d,'store')
    sh(ts,'-keygen','-key',key,check=True)
    def go(n,*cmd):
        f=open(os.path.join(d,n+'.log'),'w'); return subprocess.Popen(cmd,stdout=f,stderr=f,creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    server=go('server',ts,'-zone','t.example','-key',key,'-listen','127.0.0.1:5399','-bind')
    link=sh(os.path.join(B,'zzlink.exe'),sh(ts,'-zone','t.example','-key',key,'-link','127.0.0.1:5399',check=True),check=True)
    pid=sh(novra,'profile','add','-dir',store,link,check=True)
    for k,x in (('socks5.listen','127.0.0.1:1080'),('health.targets','1.1.1.1:443'),('tun.enabled','true'),
                ('routing.rules','[{"domain_suffix":["example.com","example.net","example.org","iana.org","iana-servers.net"],"action":"direct"}]')): sh(novra,'settings','set','-dir',store,k,x,check=True)
    print('\n=====',v); routes('before the program')
    client=go('client',novra,'connect','-dir',store,'-v',pid); t=time.time()
    read=lambda: open(os.path.join(d,'client.log'),errors='replace').read()
    while 'msg=connected' not in read() and time.time()-t<60 and client.poll() is None: time.sleep(.1)
    say('connected' if 'msg=connected' in read() else 'NOT CONNECTED\n'+read()[-2000:]); time.sleep(2)
    routes('with the device up'); look('on the first network')
    exe={'chrome':r'C:\Program Files\Google\Chrome\Application\chrome.exe','edge':r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'}
    ff=r'C:\Program Files\Mozilla Firefox\firefox.exe'
    for b,x in exe.items():
        for u,word in (('http://www.example.com/','Example Domain'),('https://www.cloudflare.com/cdn-cgi/trace','colo='),('https://www.iana.org/','Internet Assigned')):
            for i in range(3):
                at=len(read()); t=time.time(); prof=os.path.join(d,'%s-%d-%d'%(b,i,int(t*1000)))
                r=sh(x,'--headless=new','--disable-gpu','--no-first-run','--user-data-dir='+prof,'--timeout=15000','--dump-dom',u,timeout=60)
                err=re.search('ERR_[A-Z_]+',r)
                say('%-7s %s: %s %.2f s'%(b,u,'the page' if word in r else 'NOT THE PAGE '+(err[0] if err else mask(r[-150:]).replace('\n',' ')),time.time()-t))
                if i==0:
                    time.sleep(.3); six=len(re.findall(r'network=tcp dst=\[',read()[at:])); four=len(re.findall(r'network=tcp dst=ip-',read()[at:])); print('            connections of the machine meanwhile: %d over IPv6, %d over IPv4'%(six,four),flush=True)
    # .NET and Python, as programs that take the order the system gives
    say('python order:',[('6' if f==socket.AF_INET6 else '4') for f,*_ in socket.getaddrinfo('www.example.com',80,type=socket.SOCK_STREAM)])
    say('.NET:',ps("try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 15 http://www.example.com/).StatusCode } catch { $_.Exception.Message }"))
    client.send_signal(signal.CTRL_BREAK_EVENT)
    try: client.wait(20)
    except Exception: client.kill(); say('killed')
    server.kill(); time.sleep(3); routes('after it')
network(True)
