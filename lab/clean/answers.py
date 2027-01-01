#!/usr/bin/env python3
"""At how many addresses of each range the CDN answers, for a name of its own: the handshake with the
certificate checked, and the page it says what it is by. Each address is in another /24 while there are."""
import asyncio,ipaddress,random,ssl,statistics,sys,time
NAME='speed.cloudflare.com'; N=int(sys.argv[1]); ctx=ssl.create_default_context()
def some(r,n):
    p=ipaddress.ip_network(r); blocks=list(p.subnets(new_prefix=24)) if p.prefixlen<24 else [p]
    random.shuffle(blocks); out=[]
    while len(out)<n:
        for b in blocks[:n-len(out)]: out.append(str(b[random.randrange(1,255)]))
    return out
async def one(a,sem):
    async with sem:
        t=time.time()
        try:
            r,w=await asyncio.wait_for(asyncio.open_connection(a,443,ssl=ctx,server_hostname=NAME),3); took=time.time()-t
        except ssl.SSLError: return 'another certificate',0
        except (asyncio.TimeoutError,TimeoutError): return 'silent',0
        except OSError: return 'refused',0
        try:
            w.write(('GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n'%NAME).encode()); b=await asyncio.wait_for(r.read(4096),4)
            return ('answers' if b'colo=' in b else 'another page'),took
        except Exception: return 'no page',took
        finally: w.close()
async def main():
    for r in sys.argv[2:]:
        sem=asyncio.Semaphore(64); got=await asyncio.gather(*(one(a,sem) for a in some(r,N))); n={}
        for g,_ in got: n[g]=n.get(g,0)+1
        t=[x for g,x in got if g=='answers']
        print('%-18s %3d of %3d answer%s   %s'%(r,n.get('answers',0),len(got),'  median %3.0f ms'%(1000*statistics.median(t)) if t else '',{k:v for k,v in n.items() if k!='answers'}),flush=True)
asyncio.run(main())
