#!/usr/bin/env python3
"""The real program on the real tunnel device of Windows or of a Mac, whose network has no IPv6 (GitHub's
has none): pages of sites that go directly and of one that goes through the tunnel, each with addresses
of both kinds, by programs that take them in different orders. No address is shown."""
import os,re,signal,socket,ssl,statistics,struct,subprocess,sys,time
B=os.path.abspath(sys.argv[1]); VERSIONS=sys.argv[2:]; WIN=sys.platform=='win32'; OURS='198.18.110.2'; EXE='.exe' if WIN else ''
if WIN: PROGRAMS={'Chrome':r'C:\Program Files\Google\Chrome\Application\chrome.exe','Edge':r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'}
else: PROGRAMS={'Chrome':'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome','Edge':'/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge'}
SITES={'www.example.com':('/','Example Domain','direct'),'www.iana.org':('/','Internet Assigned','direct'),'www.cloudflare.com':('/cdn-cgi/trace','colo=','through the tunnel')}
DIRECT='["example.com","iana.org"]'
if os.environ.get('FAR'): # one alone goes directly, so that the program looks for names
    DIRECT='["iana.org"]'; SITES['www.example.com']=('/','Example Domain','through the tunnel')
FRESH=int(os.environ.get('FRESH','0')) # so many connections anew, each with a browser's pages first
def sh(*a,check=False,timeout=90,inp=None):
    try: p=subprocess.run(a,input=inp,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=timeout)
    except subprocess.TimeoutExpired: return 'timeout'
    if check and p.returncode: sys.exit('%s: %s%s'%(a[0],p.stdout,p.stderr))
    return (p.stdout+p.stderr).strip()
def ask(server,name,typ):
    "the addresses a resolver gives for a name"
    q=struct.pack('>HHHHHH',7,0x100,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in name.split('.'))+struct.pack('>BHH',0,typ,1)
    for _ in range(4):
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4)
        try: s.sendto(q,(server,53)); a=s.recv(4096); break
        except OSError: a=None
        finally: s.close()
    if a is None: return 'no answer'
    i=len(q); out=[]
    for _ in range(struct.unpack('>H',a[6:8])[0]):
        while a[i] and a[i]<192: i+=1+a[i]
        i+=2 if a[i]>=192 else 1
        t,_,_,l=struct.unpack('>HHIH',a[i:i+10]); i+=10
        if t==typ: out.append(socket.inet_ntop(socket.AF_INET6 if typ==28 else socket.AF_INET,a[i:i+l]))
        i+=l
    return out
def curl(n,*x):
    path,word,_=SITES[n]; t=time.time()
    p=subprocess.run(['curl'+EXE,'-s','-m','15','--noproxy','localhost','-w',' %{http_code}',*x,'https://'+n+path],capture_output=True,text=True,encoding='utf-8',errors='replace')
    return time.time()-t,'page' if word in p.stdout else 'curl %d'%p.returncode
def first6(n):
    "a program that tries IPv6 first by itself"
    path,word,_=SITES[n]; t=time.time()
    try:
        for f,_,_,_,a in sorted(socket.getaddrinfo(n,443,type=socket.SOCK_STREAM),key=lambda i:i[0]!=socket.AF_INET6):
            s=socket.socket(f,socket.SOCK_STREAM); s.settimeout(12)
            try: s.connect(a)
            except OSError: s.close(); continue
            s=ssl.create_default_context().wrap_socket(s,server_hostname=n); s.sendall(('GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: close\r\n\r\n'%(path,n)).encode()); got=b''
            while True:
                b=s.recv(65536)
                if not b: break
                got+=b
            return time.time()-t,'page' if word.encode() in got else 'another answer'
        return time.time()-t,'not reached'
    except Exception as e: return time.time()-t,type(e).__name__
def browser(x,n,d,i):
    path,word,_=SITES[n]; t=time.time()
    r=sh(x,'--headless=new','--disable-gpu','--no-first-run','--disable-background-networking','--disable-component-update','--disable-sync',*([] if WIN else ['--no-sandbox']),'--user-data-dir='+os.path.join(d,'p%d-%d'%(i,int(t*1000))),'--timeout=15000','--dump-dom','https://'+n+path,timeout=60)
    took=time.time()-t; e=re.search('ERR_[A-Z_]+',r)
    for p in PROGRAMS.values():  # nothing of it goes on beside what comes next
        if WIN: sh('taskkill','/F','/T','/IM',os.path.basename(p))
        else: sh('pkill','-9','-f',p)
    return took,'page' if word in r else e[0] if e else 'nothing'
SWIFT='''
import Foundation
let url=URL(string: CommandLine.arguments[1])!
for _ in 0..<Int(CommandLine.arguments[3])! {
  let c=URLSessionConfiguration.ephemeral; c.timeoutIntervalForRequest=12; c.connectionProxyDictionary=[:]
  let s=URLSession(configuration: c), done=DispatchSemaphore(value: 0), t=Date()
  s.dataTask(with: url) { d, _, e in
    let text=String(decoding: d ?? Data(), as: UTF8.self)
    print(String(format: "%.3f ", Date().timeIntervalSince(t))+(text.contains(CommandLine.arguments[2]) ? "page" : "error \\((e as NSError?)?.code ?? 0)")); done.signal()
  }.resume()
  done.wait(); s.invalidateAndCancel()
}
'''
def system(n,d,k):
    "what the system itself has for programs: URLSession on a Mac, .NET on Windows"
    path,word,_=SITES[n]; out=[]
    if WIN:
        r=sh('powershell','-NoProfile','-NonInteractive','-Command',"1..%d | ForEach-Object { $t=Get-Date; try { $c=(Invoke-WebRequest -UseBasicParsing -DisableKeepAlive -TimeoutSec 15 'https://%s').Content; if ($c -is [byte[]]) { $c=[Text.Encoding]::UTF8.GetString($c) }; $r=if ($c.Contains('%s')) { 'page' } else { 'another answer' } } catch { $r='error' }; '{0} {1}' -f [int]((Get-Date)-$t).TotalMilliseconds,$r }"%(k,n+path,word),timeout=300)
        return [(float(l.split(' ',1)[0])/1000,l.split(' ',1)[1]) for l in r.splitlines() if re.match(r'\d+ ',l)]
    return [(float(l.split(' ',1)[0]),l.split(' ',1)[1]) for l in sh(B+'/session','https://'+n+path,word,str(k),timeout=300).splitlines() if re.match(r'\d',l)]
if not WIN:
    open(B+'/session.swift','w').write(SWIFT); print(sh('swiftc','-O','-o',B+'/session',B+'/session.swift',timeout=600))
SIX={n:ask('1.1.1.1',n,28) for n in SITES}
print('the sites have IPv6 addresses:',{n:len(x) for n,x in SIX.items()},flush=True)
def say(who,n,got):
    ok=[t for t,r in got if r=='page']; bad={}
    for _,r in got:
        if r!='page': bad[r]=bad.get(r,0)+1
    print('   %-23s %-19s %-19s %2d of %2d came%s%s'%(who,n,SITES[n][2],len(ok),len(got),'  median %5.0f ms, worst %5.0f'%(1000*statistics.median(ok),1000*max(ok)) if ok else '','  '+', '.join('%s x%d'%x for x in bad.items()) if bad else ''),flush=True)
if not all(v.endswith('~') for v in VERSIONS): print('\n===== without the program')
for n in ([] if all(v.endswith('~') for v in VERSIONS) else SITES):
    say('curl',n,[curl(n) for _ in range(5)])
    for b,x in PROGRAMS.items():
        if os.path.exists(x): say(b,n,[browser(x,n,os.environ.get('RUNNER_TEMP','/tmp'),i) for i in range(4)])
def main(v):
    "version v; with a + behind it everything goes directly, and nothing through the tunnel; with a ~ it is seen whether names follow the network"
    v,every,only=v.rstrip('+~'),v.endswith('+'),v.endswith('~')
    d=os.path.join(os.environ.get('RUNNER_TEMP','/tmp'),'six-%s-%d'%(v,time.time())); os.makedirs(d)
    ts=os.path.join(B,'tunnelserver'+EXE); novra=os.path.join(B,v,'novra'+EXE); key=os.path.join(d,'key'); store=os.path.join(d,'store')
    sh(ts,'-keygen','-key',key,check=True)
    def go(n,*cmd): return subprocess.Popen(cmd,stdout=open(os.path.join(d,n+'.log'),'w'),stderr=subprocess.STDOUT,**({'creationflags':subprocess.CREATE_NEW_PROCESS_GROUP} if WIN else {}))
    server=go('server',ts,'-zone','t.example','-key',key,'-listen','127.0.0.1:5399','-bind')
    link=sh(os.path.join(B,'zzlink'+EXE),sh(ts,'-zone','t.example','-key',key,'-link','127.0.0.1:5399',check=True),check=True)
    pid=sh(novra,'profile','add','-dir',store,link,check=True)
    for k,x in (('socks5.listen','127.0.0.1:1080'),('health.targets','1.1.1.1:443'),('tun.enabled','true'),('routing.rules','[{"domain_suffix":%s,"action":"direct"}]'%DIRECT)): sh(novra,'settings','set','-dir',store,k,x,check=True)
    if every: sh(novra,'settings','set','-dir',store,'routing.default','direct',check=True)
    client=go('client',novra,'connect','-dir',store,'-v',pid); t=time.time()
    read=lambda: open(os.path.join(d,'client.log'),errors='replace').read()
    while 'msg=connected' not in read() and time.time()-t<60 and client.poll() is None: time.sleep(.1)
    print('\n=====',v,'(everything directly)' if every else '','connected' if 'msg=connected' in read() else 'NOT CONNECTED\n'+re.sub(r'[0-9a-fA-F.:]{7,}','ADDR',read()[-2500:]),flush=True); time.sleep(2)
    for n in SITES: print('   the device gives %-19s %d addresses of IPv4, %s of IPv6; the system, in this order: %s'%(n,len(ask(OURS,n,1)),len(ask(OURS,n,28)),' '.join('six' if i[0]==socket.AF_INET6 else 'four' for i in socket.getaddrinfo(n,443,type=socket.SOCK_STREAM))),flush=True)
    if only:
        "the network is given IPv6, as the system sees it, and loses it again: what the device gives of names is to follow"
        def gives(why):
            s=time.time(); want=why!='a network without IPv6'
            while time.time()-s<15 and (len(ask(OURS,'www.example.com',28))>0)!=want: time.sleep(.2)
            print('   %-28s %s  (after %.1f s)'%(why+':','; '.join('%s %d of IPv4, %d of IPv6'%(n,len(ask(OURS,n,1)),len(ask(OURS,n,28))) for n in SITES),time.time()-s),flush=True)
        gives('a network without IPv6')
        if WIN:
            alias=sh('powershell','-NoProfile','-Command',"(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1).InterfaceAlias")
            give="New-NetIPAddress -InterfaceAlias '%s' -IPAddress 2001:db8:77::2 -PrefixLength 64 -DefaultGateway 2001:db8:77::1 | Out-Null"%alias
            take="Remove-NetIPAddress -IPAddress 2001:db8:77::2 -Confirm:$false; Remove-NetRoute -DestinationPrefix ::/0 -NextHop 2001:db8:77::1 -Confirm:$false"
            change=lambda on: sh('powershell','-NoProfile','-Command',give if on else take)
        else:
            sc=lambda *l: sh('scutil',inp='\n'.join(('open',)+l+('quit','')))
            name=re.search(r'UserDefinedName : (.+)',sc('show Setup:/Network/Service/'+re.search(r'PrimaryService : (\S+)',sc('show State:/Network/Global/IPv4'))[1]))[1]
            change=lambda on: sh('networksetup',*(('-setv6manual',name,'2001:db8:77::2','64','2001:db8:77::1') if on else ('-setv6off',name)))
        for _ in range(2):
            print('     ',change(True)[:300]); gives('one with IPv6'); print('     ',change(False)[:300]); gives('a network without IPv6')
    if FRESH:
        "what the first pages after connecting take, in a browser, of a site through the tunnel"
        x=next(p for p in PROGRAMS.values() if os.path.exists(p))
        for i in range(3):
            took,r=browser(x,'www.cloudflare.com',d,i); print('   page %d after connecting: %.1f s, %s'%(i+1,took,r),flush=True)
        for l in read().splitlines():
            if 'nothing over IPv6' in l: print('  ',l[l.index('level='):][:200])
    for n in ([] if only or FRESH else SITES):
        k=1 if SITES[n][2]=='direct' or os.environ.get('FAR') else 2
        say('curl',n,[curl(n) for _ in range(20//k)])
        say('one that tries 6 first',n,[first6(n) for _ in range(20//k)])
        for b,x in PROGRAMS.items():
            if os.path.exists(x): say(b,n,[browser(x,n,d,i) for i in range(12//k)])
        say('.NET' if WIN else 'URLSession',n,system(n,d,20//k))
        if SIX[n]: say('an IPv6 address it kept',n,[curl(n,'--resolve','%s:443:[%s]'%(n,SIX[n][0])) for _ in range(10//k)])
    if WIN: client.send_signal(signal.CTRL_BREAK_EVENT)
    else: client.send_signal(signal.SIGINT)
    try: client.wait(20)
    except Exception: client.kill(); print('killed')
    server.kill(); time.sleep(3)
for v in VERSIONS: main(v)
