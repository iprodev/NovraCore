#!/usr/bin/env python3
"""cheap-setup.py PCAP [SKIP]: of the connections to the CDN in a capture of netlab's (-capture) after the first SKIP (2): how many packets it took till the
server's answer to the request, in how many round trips, and how many it took to end each: from the first with FIN or RST on."""
import struct, sys
from collections import Counter
def read(path):
    d=open(path,'rb').read(); at=24; out=[]
    while at+16<=len(d):
        s,us,n,_=struct.unpack('<IIII',d[at:at+16]); at+=16; out.append((s+us/1e6,d[at:at+n])); at+=n
    return out
def tcp(b):
    if len(b)<40 or b[0]>>4!=4 or b[9]!=6: return None
    h=(b[0]&15)*4; sp,dp,seq,ack=struct.unpack('>HHII',b[h:h+12]); o=(b[h+12]>>4)*4; fl=b[h+13]; tot=struct.unpack('>H',b[2:4])[0]
    return (b[12:16],sp,b[16:20],dp,seq,ack,fl,tot-h-o,b[h+o:tot])
def conns(path,lo=0,hi=1e12):
    c={}; order=[]
    for t,b in read(path):
        x=tcp(b)
        if not x: continue
        src,sp,dst,dp,seq,ack,fl,n,pay=x
        up=dp==443
        if not up and sp!=443: continue
        k=(sp,dst) if up else (dp,src)
        if up and fl&2 and not fl&16:
            if k in c and any(p[2]&2 and p[1] and p[4]!=seq for p in c[k]): c[k]=[]; order.append(c[k])   # the port again
            elif k not in c: c[k]=[]; order.append(c[k])
        if k in c: c[k].append((t,up,fl,n,seq,ack,pay))
    return [x for x in order if x and lo<=x[0][0]<hi]
def what(c):
    """The making: up to the last packet of the server's flight in which the session's first bytes come. A flight of the server's is
    what comes with something in it after the client sent something; the certificate or its stead is the first, the answer to the request the
    second; in the old way the session's own answer the third, and what it says to the short connection's hello the fourth."""
    flights=[]; last=None
    for i,(t,up,fl,n,*_) in enumerate(c):
        if n<=0 or fl&2: continue
        if up:
            if last!='u': flights.append(['u',i,i]); last='u'
            else: flights[-1][2]=i
        else:
            if last!='d': flights.append(['d',i,i]); last='d'
            else: flights[-1][2]=i
    return flights
def main():
    a=sys.argv[1:]; ls=0
    if '-l' in a: i=a.index('-l'); ls=int(a[i+1]); del a[i:i+2]
    cs=conns(a[0],*(float(x) for x in a[1:3])) if len(a)>2 else conns(a[0])
    print(len(cs),'connections')
    for c in cs[1:1+ls]:
        t0=c[0][0]; print('---')
        for t,up,fl,n,seq,ack,pay in c:
            f=''.join(x for x,b in zip('FSRPA',(1,2,4,8,16)) if fl&b); print(f"  {1000*(t-t0):8.1f} {'->' if up else '<-'} {f:4} {n:5} {pay[:3].hex()}")
cs=conns(sys.argv[1]); skip=int(sys.argv[2]) if len(sys.argv)>2 else 2
make=Counter(); trips=Counter(); end=Counter(); n=0
for c in cs[skip:]:
    fl=what(c); down=[f for f in fl if f[0]=='d']
    # TLS's answer, and then that to the request
    if len(down)<2: make['never']+=1; continue
    n+=1; make[down[1][1]+1]+=1; trips[1+len([f for f in fl if f[0]=='u' and f[1]<down[1][1]])]+=1
    e=[i for i,p in enumerate(c) if p[2]&5]
    end[len(c)-e[0] if e else 0]+=1
print(n,'connections'); print('packets to make one:',sorted(make.items(),key=str)); print('round trips:',sorted(trips.items())); print('packets to end one:',sorted(end.items()))
