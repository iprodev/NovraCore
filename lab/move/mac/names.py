#!/usr/bin/env python3
"""What of a Mac's names leaves by its own interface while the device is up."""
import os,random,re,shutil,signal,socket,struct,subprocess,sys,time
B=sys.argv[1]; OURS='198.18.110.2'
def sh(*a,inp=None,check=False,timeout=60):
    try: p=subprocess.run(a,input=inp,capture_output=True,text=True,errors='replace',timeout=timeout)
    except subprocess.TimeoutExpired: return 'timeout'
    if check and p.returncode: sys.exit('%s: %s%s'%(' '.join(a),p.stdout,p.stderr))
    return p.stdout+p.stderr
iface=re.search(r'PrimaryInterface : (\S+)',sh('scutil',inp='open\nshow State:/Network/Global/IPv4\nquit\n'))[1]
def names(d,title):
    cap=os.path.join(d,'n.txt'); f=open(cap,'w'); p=subprocess.Popen(['tcpdump','-i',iface,'-n','-l','port 53 or port 5353 or port 853'],stdout=f,stderr=subprocess.DEVNULL); time.sleep(2)
    sh('dscacheutil','-flushcache'); sh('killall','-HUP','mDNSResponder'); time.sleep(1); tag='%06x'%random.randrange(1<<24)
    for i in range(6): sh('dscacheutil','-q','host','-a','name','nvg%d-%s.wikipedia.org'%(i,tag))
    for i in range(6): sh('python3','-c',"import socket\ntry: socket.getaddrinfo('nvr%d-%s.wikipedia.org',80)\nexcept Exception: pass"%(i,tag))
    for i in range(3): sh('curl','-s','-o','/dev/null','-m','8','http://nvc%d-%s.wikipedia.org/'%(i,tag))
    chrome='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'
    if os.path.exists(chrome):
        for i in range(3): sh(chrome,'--headless=new','--disable-gpu','--no-first-run','--no-sandbox','--user-data-dir='+os.path.join(d,'c%d%d'%(i,int(time.time()))),'--timeout=8000','--dump-dom','http://nve%d-%s.wikipedia.org/'%(i,tag),timeout=40)
    time.sleep(1); p.send_signal(signal.SIGINT); p.wait(); f.close(); t=open(cap).read()
    print('NAMES',title); 
    for w,what in (('g','dscacheutil (6)'),('r','getaddrinfo (6)'),('c','curl (3)'),('e','Chrome (3)')): print('     %-18s left by %s: %d'%(what,iface,len(set(re.findall(r'nv%s\d+-%s'%(w,tag),t)))),flush=True)
d='/tmp/nvnames'; shutil.rmtree(d,ignore_errors=True); os.makedirs(d)
names(d,'without the program')
sh(B+'/tunnelserver','-keygen','-key',d+'/key',check=True)
def go(n,*cmd): return subprocess.Popen(cmd,stdout=open('%s/%s.log'%(d,n),'w'),stderr=subprocess.STDOUT)
server=go('server',B+'/tunnelserver','-zone','t.example','-key',d+'/key','-listen','127.0.0.1:5399','-bind')
link=sh(B+'/zzlink',sh(B+'/tunnelserver','-zone','t.example','-key',d+'/key','-link','127.0.0.1:5399',check=True).strip(),check=True).strip()
novra=B+'/novra-now'; pid=sh(novra,'profile','add','-dir',d+'/store',link,check=True).strip()
for k,x in (('health.targets','1.1.1.1:443'),('tun.enabled','true')): sh(novra,'settings','set','-dir',d+'/store',k,x,check=True)
client=go('client',novra,'connect','-dir',d+'/store','-v',pid); t=time.time()
while 'msg=connected' not in open(d+'/client.log').read() and time.time()-t<60: time.sleep(.1)
print('connected' if 'msg=connected' in open(d+'/client.log').read() else open(d+'/client.log').read()[-2000:]); time.sleep(2)
names(d,'with the device up'); names(d,'again')
client.send_signal(signal.SIGINT); client.wait(20); server.kill(); time.sleep(2); names(d,'after it')
