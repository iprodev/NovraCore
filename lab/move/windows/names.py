#!/usr/bin/env python3
"""The real program on Windows' real tunnel device: the machine goes to a network with another resolver,
its adapter is turned off and on again, and what of its names leaves by its other adapters is counted.
Addresses are shown as names given in turn."""
import os,random,re,shutil,signal,socket,struct,subprocess,sys,threading,time
B=sys.argv[1]; VERSIONS=sys.argv[2].split(','); PARTS=sys.argv[3].split(',') if len(sys.argv)>3 else ['other','off','names']
OURS='198.18.110.2'; NEW='8.8.8.8'
seen={OURS:'OURS',NEW:'NEW','1.1.1.1':'1.1.1.1','127.0.0.1':'LO','0.0.0.0':'0.0.0.0','128.0.0.0':'128.0.0.0'}
def mask(s):
    s=re.sub(r'\b\d+\.\d+\.\d+\.\d+\b',lambda m:seen.setdefault(m[0],'IP%d'%len(seen)),s)
    return re.sub(r'\b[0-9a-fA-F]{0,4}:[0-9a-fA-F:]{3,}(%\w+)?',lambda m:seen.setdefault(m[0],'SIX%d'%len(seen)),s)
def sh(*a,check=False,timeout=120):
    try: p=subprocess.run(a,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=timeout)
    except subprocess.TimeoutExpired: return 'timeout'
    if check and p.returncode: sys.exit('%s: %s%s'%(' '.join(a),p.stdout,p.stderr))
    return (p.stdout+p.stderr).strip()
def ps(c): return sh('powershell','-NoProfile','-NonInteractive','-Command',c)
T0=time.time()
def say(*a): print('%7.1f'%(time.time()-T0),mask(' '.join(map(str,a))),flush=True)
def lines(s): print(mask('\n'.join('            '+l for l in s.splitlines() if l.strip())),flush=True)
alias=ps("(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1).InterfaceAlias")
old=ps("(Get-DnsClientServerAddress -InterfaceAlias '%s' -AddressFamily IPv4).ServerAddresses -join ','"%alias).split(',')
say(ps("(Get-CimInstance Win32_OperatingSystem).Caption + ' ' + [Environment]::OSVersion.Version"),'; the adapter:',alias,'its resolvers:',old)
def routes(why): say(why); lines(ps("Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1' } | ForEach-Object { '{0} {1} {2} {3} metric {4}+{5}' -f $_.DestinationPrefix,$_.NextHop,$_.ifIndex,$_.InterfaceAlias,$_.RouteMetric,$_.InterfaceMetric }"))
def network(first):
    if first: ps("Remove-NetFirewallRule -DisplayName nvold -ErrorAction SilentlyContinue; Set-DnsClientServerAddress -InterfaceAlias '%s' -ResetServerAddresses"%alias)
    else: say(ps("New-NetFirewallRule -DisplayName nvold -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress %s | Out-Null; Set-DnsClientServerAddress -InterfaceAlias '%s' -ServerAddresses %s"%(','.join(old),alias,NEW)) or 'another resolver, and the first out of reach')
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
        t=time.time(); p=subprocess.run(['curl.exe','-4','-s','-o','NUL','-w','%{http_code}','-m','12',*x,u],capture_output=True,text=True)
        return '%s: %s (curl %d) %.2f s'%(what,p.stdout,p.returncode,time.time()-t)
    return 'PAGES  '+one('https://www.cloudflare.com/cdn-cgi/trace','through the tunnel','--noproxy','*')+'   '+one('http://www.example.com/','direct','--noproxy','*')+'   '+one('http://example.org/','direct, by the proxy','--socks5-hostname','127.0.0.1:1080')
def look(where): say(where+': ',dig(next(NAMES))); say('   ',page())
def packets(path):
    "the questions in a capture: (name, where to)"
    b=open(path,'rb').read(); i=0; out=[]
    while i+12<=len(b):
        kind,size=struct.unpack('<II',b[i:i+8])
        if size<12 or i+size>len(b): break
        if kind==6:
            n=struct.unpack('<I',b[i+20:i+24])[0]; p=b[i+28:i+28+n]
            for m in re.finditer(rb'(?=([\x01-\x3f])nv[a-z]\d+-)',p):
                at=m.start()-20
                if at<0 or p[at+2:at+4]!=b'\0\x35': continue
                name=[]; j=m.start()
                while j<len(p) and p[j]: name.append(p[j+1:j+1+p[j]].decode('latin1')); j+=1+p[j]
                to='?'
                if at>=20 and p[at-20]==0x45 and p[at-11]==17: to=socket.inet_ntoa(p[at-4:at])
                elif at>=40 and p[at-40]>>4==6: to=socket.inet_ntop(socket.AF_INET6,p[at-16:at])
                out.append(('.'.join(name).lower(),to))
        i+=size
    return out
def names(d,title):
    "what of the system's own lookups leaves, and by where"
    etl,cap=os.path.join(d,'n.etl'),os.path.join(d,'n.pcapng')
    for f in (etl,cap):
        if os.path.exists(f): os.remove(f)
    ps('Clear-DnsClientCache'); sh('pktmon','stop'); sh('pktmon','filter','remove'); sh('pktmon','filter','add','nv','-p','53')
    r=sh('pktmon','start','--capture','--comp','nics','--pkt-size','0','--file-name',etl)
    if 'rror' in r or not r: say('pktmon:',r[:400])
    tag='%06x'%random.randrange(1<<24); ways={'g':"try { [System.Net.Dns]::GetHostAddresses('%s') | Out-Null } catch {}",'r':"Resolve-DnsName -Name '%s' -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null"}
    for w,c in ways.items():
        for i in range(6): ps(c%('nv%s%d-%s.wikipedia.org'%(w,i,tag)))
    for i in range(3): subprocess.run(['curl.exe','-4','-s','-o','NUL','-m','8','--noproxy','*','http://nvc%d-%s.wikipedia.org/'%(i,tag)])
    edge=r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    for i in range(3): sh(edge,'--headless=new','--disable-gpu','--no-first-run','--user-data-dir='+os.path.join(d,'e%d%d'%(i,int(time.time()))),'--timeout=8000','--dump-dom','http://nve%d-%s.wikipedia.org/'%(i,tag),timeout=40)
    time.sleep(1); sh('pktmon','stop'); r=sh('pktmon','etl2pcap',etl,'--out',cap)
    if not os.path.exists(cap): say('no capture:',r[:300]); return
    got={}
    for n,to in packets(cap): got.setdefault(n[2],{}).setdefault(to,set()).add(n.split('-')[0]+('' if n.endswith('.wikipedia.org') else ' (as '+n.split('.',1)[1]+')'))
    say('NAMES',title)
    for w,what in (('g','getaddrinfo (6)'),('r','Resolve-DnsName (6)'),('c','curl (3)'),('e','Edge (3)')):
        lines('%-20s '%what+'; '.join('to %s: %d'%(to,len({x.split(' ')[0] for x in s})) for to,s in sorted(got.get(w,{}).items())) if got.get(w) else '%-20s none seen'%what)
def ncsi(why):
    "what the system takes its connections to be"
    say('CONNECTIVITY',why); lines(ps("Get-NetConnectionProfile | ForEach-Object { '{0}: IPv4 {1}, IPv6 {2}' -f $_.InterfaceAlias,$_.IPv4Connectivity,$_.IPv6Connectivity }; $m=[Activator]::CreateInstance([Type]::GetTypeFromCLSID('DCB00C01-570F-4A9B-8D69-199FDBA5723B')); 'the whole: IsConnectedToInternet {0}, 0x{1:x}' -f $m.IsConnectedToInternet,$m.GetConnectivity()"))
def again(why):
    "has the system look at its connections anew"
    say(why,'the network location service is started anew:',ps("Restart-Service NlaSvc -Force -ErrorAction SilentlyContinue; Restart-Service netprofm -Force -ErrorAction SilentlyContinue; (Get-Service NlaSvc,netprofm | ForEach-Object { $_.Name+' '+$_.Status }) -join ', '"))
    for w in (10,20): time.sleep(w); ncsi('%d s after'%(10 if w==10 else 30))
def speed(why):
    "how soon the system answers a program that asks for names"
    ps('Clear-DnsClientCache'); tag='%06x'%random.randrange(1<<24); a=[]; b=[]
    for n in ('www.wikipedia.org','www.mozilla.org','www.kernel.org','www.debian.org','www.python.org','www.rust-lang.org','go.dev','www.w3.org','www.ietf.org','www.gnu.org'):
        t=time.time()
        try: socket.getaddrinfo(n,80,socket.AF_INET); a.append(time.time()-t)
        except Exception as e: a.append(99)
    for i in range(6):
        t=time.time()
        try: socket.getaddrinfo('nvs%d-%s.wikipedia.org'%(i,tag),80,socket.AF_INET)
        except Exception: pass
        b.append(time.time()-t)
    say('LOOKUPS',why+': names that are:',' '.join('%.2f'%x for x in a),'; names that are not:',' '.join('%.2f'%x for x in b))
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
    if 'names' in PARTS and v==VERSIONS[0]: names(d,'without the program')
    client=go('client',novra,'connect','-dir',store,'-v',pid); t=time.time()
    read=lambda: open(os.path.join(d,'client.log'),errors='replace').read()
    while 'msg=connected' not in read() and time.time()-t<60 and client.poll() is None: time.sleep(.1)
    say('connected' if 'msg=connected' in read() else 'NOT CONNECTED\n'+read()[-2000:]); time.sleep(2)
    routes('with the device up'); say('resolver of the device:',ps("(Get-DnsClientServerAddress -InterfaceAlias novra0 -AddressFamily IPv4).ServerAddresses") or 'NONE SET'); lines(ps("Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { 'resolvers of {0}: {1}' -f $_.InterfaceAlias,($_.ServerAddresses -join ' ') }")); look('on the first network')
    if 'names' in PARTS: names(d,'with the device up')
    if 'ways' in PARTS:
        speed('as it is'); ncsi('as it is'); again('as it is')
        for way,on,off in (('NRPT',"Add-DnsClientNrptRule -Namespace '.' -NameServers %s"%OURS,"Get-DnsClientNrptRule | Remove-DnsClientNrptRule -Force"),
                           ('port 53 blocked on the adapter',"New-NetFirewallRule -DisplayName nv53u -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -InterfaceAlias '%s' | Out-Null; New-NetFirewallRule -DisplayName nv53t -Direction Outbound -Action Block -Protocol TCP -RemotePort 53 -InterfaceAlias '%s' | Out-Null"%(alias,alias),"Remove-NetFirewallRule -DisplayName nv53u,nv53t")):
            say('-----',way,ps(on)); time.sleep(2); names(d,way); speed(way); ncsi(way); again(way); say('away',ps(off)); time.sleep(2)
        again('as it was')
    if 'policy' in PARTS:
        k="HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig\\{11111111-1111-1111-1111-111111111111}"
        say('a rule of the administrator:',ps("New-Item -Force '%s' | Out-Null; New-ItemProperty '%s' Version -Value 2 -PropertyType DWord | Out-Null; New-ItemProperty '%s' Name -Value @('.corp.test') -PropertyType MultiString | Out-Null; New-ItemProperty '%s' GenericDNSServers -Value '192.0.2.53' -PropertyType String | Out-Null; New-ItemProperty '%s' ConfigOptions -Value 8 -PropertyType DWord | Out-Null; gpupdate /force | Out-Null; sc.exe control dnscache paramchange | Out-Null; (Get-DnsClientNrptPolicy | ForEach-Object { $_.Namespace }) -join ' '"%((k,)*5)))
        time.sleep(3); names(d,'with a rule of the administrator'); ps("Remove-Item -Recurse -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig'; gpupdate /force | Out-Null; sc.exe control dnscache paramchange | Out-Null"); time.sleep(3); names(d,'without it again')
    if 'other' in PARTS:
        network(False); time.sleep(4); look('on another network'); look('on another network, again')
        if 'names' in PARTS: names(d,'on another network')
        network(True); time.sleep(4); look('back on the first')
    if 'off' in PARTS:
        for turn in (1,2):
            say('OFF',turn,ps("Disable-NetAdapter -Name '%s' -Confirm:$false"%alias)); time.sleep(4); routes('while it is off')
            say('ON',turn,ps("Enable-NetAdapter -Name '%s'"%alias))
            for _ in range(60):
                if ps("(Get-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias '%s' -ErrorAction SilentlyContinue).NextHop"%alias): break
                time.sleep(1)
            routes('it has its route again')
            for wait in (0,3,6,10): time.sleep(wait); look('%d s on'%wait)
        if 'names' in PARTS: names(d,'after the adapter was off')
    print(mask('\n'.join('    '+l[l.index('level='):][:230] for l in read().splitlines() if 'level=' in l and not re.search('_dns|stream|KCP|trying again|DNS quer|DNS way|resolvers of few|no more resolvers|a name was not',l) and re.search('level=(WARN|INFO|ERROR)|others now|do not answer',l))[-5000:]))
    client.send_signal(signal.CTRL_BREAK_EVENT)
    try: client.wait(20)
    except Exception: client.kill(); say('killed')
    server.kill(); time.sleep(3); routes('after it')
network(True)
