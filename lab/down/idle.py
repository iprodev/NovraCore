#!/usr/bin/env python3
"""idle.py BUILD WAY PHONES [SECS]: so many phones, each a program of its own and a user of its own, over WAY (scrambled, quic: scrambled with a password,
plain-quic) on the loopback; each fetches a page of 200 KB and is quiet then. What the server holds after SECS: its memory in the system's eyes, and
what its last collection of garbage found in use. A line in idle.res there. LAB names the folder that has bin/."""
import http.server, json, os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time
b,way,n=sys.argv[1],sys.argv[2],int(sys.argv[3]); secs=int(sys.argv[4]) if len(sys.argv)>4 else 260
L=os.path.abspath(os.environ.get('LAB','.')); B=f'{L}/bin'; S=f'{B}/server-{b}'; C=f'{B}/client-{b}'; d=tempfile.mkdtemp(prefix='idle-'); page=b'x'*200_000
def port(kind=socket.SOCK_STREAM):
    s=socket.socket(socket.AF_INET,kind); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
class H(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def do_GET(self): self.send_response(200); self.send_header('Content-Length',str(len(page))); self.end_headers(); self.wfile.write(page)
    def log_message(self,*a): pass
web=http.server.ThreadingHTTPServer(('127.0.0.1',0),H); threading.Thread(target=web.serve_forever,daemon=True).start()
if way=='scrambled': ins=[dict(type='scrambled',listen=f'127.0.0.1:{port()}',address='127.0.0.1',secret='a-secret-to-scramble-with')]
else:
    i=dict(type='quic',listen=f'127.0.0.1:{port(socket.SOCK_DGRAM)}',address='127.0.0.1',name='lab.test')
    if way=='quic': i['obfs']="the lab's own password"
    ins=[i]
cfg=f'{d}/config.json'
json.dump(dict(address='127.0.0.1',key_file=f'{d}/server.key',state=f'{d}/state.json',isp_list='off',exit=dict(allow_private=True),inbounds=ins,users=[]),open(cfg,'w'))
subprocess.run([S,'keygen','-key',f'{d}/server.key'],check=True,capture_output=True)
links=[re.search(r'novra://\S+',subprocess.run([S,'user','add',f'u{i}','-config',cfg],capture_output=True,text=True).stdout)[0] for i in range(n)]
log=open(f'{d}/server.log','wb'); srv=subprocess.Popen([S,'run','-config',cfg],stdout=log,stderr=subprocess.STDOUT,env={**os.environ,'GODEBUG':'gctrace=1'}); time.sleep(1.5)
def rss(): return int(re.search(r'VmRSS:\s+(\d+)',open(f'/proc/{srv.pid}/status').read())[1])
r0=rss(); cl=[]
for i,l in enumerate(links):
    h=f'{d}/h{i}'; os.mkdir(h); p=port()
    cl.append((p,subprocess.Popen([C,'connect','-listen',f'127.0.0.1:{p}',l],stdout=open(f'{h}/log','wb'),stderr=subprocess.STDOUT,env={'PATH':os.environ['PATH'],'HOME':h})))
    time.sleep(.05)
t0=time.time(); time.sleep(6); ok=0
for p,_ in cl:
    r=subprocess.run(['curl','-s','-m','20','-o','/dev/null','-w','%{size_download}','-x',f'socks5h://127.0.0.1:{p}',f'http://127.0.0.1:{web.server_address[1]}/'],capture_output=True,text=True,env={'PATH':os.environ['PATH']}); ok+=r.stdout=='200000'
while time.time()-t0<secs: time.sleep(1)
r1=rss(); alive=sum(p.poll() is None for _,p in cl)
text=open(f'{d}/server.log',errors='replace').read(); gc=[l for l in text.split('\n') if l.startswith('gc ')]
live=int(re.search(r'\d+->\d+->(\d+) MB',gc[-1])[1]) if gc else -1; stacks=int(re.search(r'(\d+) MB stacks',gc[-1])[1]) if gc else -1
line=f'{b} {way} {n} phones ({ok} pages, {alive} there): the server {r0/1024:.0f} MB with none, {r1/1024:.0f} with them: {(r1-r0)/max(n,1):.0f} KB each; in use {live} MB and {stacks} of stacks, {len(gc)} collections'
print(line,flush=True); open(f'{L}/idle.res','a').write(line+'\n')
for _,p in cl: p.kill()
for _,p in cl: p.wait()
srv.terminate(); srv.wait(); web.shutdown(); shutil.rmtree(d,ignore_errors=True)
