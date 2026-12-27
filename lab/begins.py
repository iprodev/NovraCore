# begins.py FILE [HEX PREFIX [all]]: of each flow over UDP to the ways in a capture (netlab -capture), what went
# first, what went after 15 s of silence, and how many flows there were; with all, whether the three packets
# of begins.sh went whole and in order. It prints no address.
import struct,sys,collections,re
f=open(sys.argv[1],'rb').read()
want=sys.argv[2] if len(sys.argv)>2 else '0d0a0d0a'
mag=struct.unpack('<I',f[:4])[0]; ns=mag==0xa1b23c4d
i=24; flows=collections.OrderedDict()
while i+16<=len(f):
    s,u,n,_=struct.unpack('<IIII',f[i:i+16]); i+=16; p=f[i:i+n]; i+=n
    if len(p)<28 or p[0]>>4!=4 or p[9]!=17: continue
    h=(p[0]&15)*4; sp,dp=struct.unpack('>HH',p[h:h+4])
    if 53 in (sp,dp): continue
    t=s+u/(1e9 if ns else 1e6); a='.'.join(map(str,p[12:16])); b='.'.join(map(str,p[16:20]))
    up=a.startswith('192.0.2.') or a.startswith('10.')
    k=(sp,b,dp) if up else (dp,a,sp)
    flows.setdefault(k,[]).append((t,up,p[h+8:]))
def what(d):
    if d.startswith(bytes.fromhex(want)): return 'X'
    if len(d)>=20 and d[:2]==b'\0\1' and d[4:8]==bytes.fromhex('2112a442'): return 'STUN'
    if len(d)>6 and d[0]&0xc0==0xc0: return 'QUIC-long'
    return 'data'
first=collections.Counter(); again=0; silent=0; seen=set(); same=0; perflow=[]
for k,l in flows.items():
    ups=[(t,d) for t,up,d in l if up]
    if not ups: continue
    seq=[what(d) for _,d in ups[:4]]
    first[' '.join(seq[:3])]+=1
    perflow.append(len(l))
    for d in [d for _,d in ups if what(d)=='X']:
        same+=d in seen; seen.add(d)
    last=ups[0][0]
    for (t,d) in ups[1:]:
        if t-last>=15:
            silent+=1; again+=what(d)=='X'
        last=t
print(f'{len(flows)} flows, {sum(perflow)/max(len(perflow),1):.0f} packets each; first of each:',dict(first),f'; after 15 s of silence {again} of {silent} began so again; {len(seen)} texts, {same} the same as one before')
# The packets that go ahead, in their order: T of begins.sh.
if len(sys.argv)>3:
    pat=[re.compile(rb'^\x0d\x0a\x0d\x0a.{12}$',re.S),re.compile(rb'^GET[a-zA-Z]{5,9}[0-9]{3}$'),re.compile(rb'^.{8}$',re.S)]
    good=bad=0
    for k,l in flows.items():
        ups=[(t,d) for t,up,d in l if up]
        for i,(t,d) in enumerate(ups):
            if pat[0].match(d):
                ok=len(ups)>i+2 and all(p.match(ups[i+j][1]) for j,p in enumerate(pat)) and ups[i+2][0]-t<0.02
                good+=ok; bad+=not ok
    print(f'   whole and in order, one right after another: {good}, not: {bad}')
    c=[struct.unpack('>II',d[4:12]) for k,l in flows.items() for t,up,d in l if up and pat[0].match(d)]
    print('   the time and the counter of each:',c[:8])
