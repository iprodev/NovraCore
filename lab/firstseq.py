# firstseq.py FILE: the flows from the phone in a capture (netlab -capture), in the order they began: the protocol, the port of the
# other end, and what each began with. It prints no address.
import struct,sys
f=open(sys.argv[1],'rb').read()
mag=struct.unpack('<I',f[:4])[0]; ns=mag==0xa1b23c4d
i=24; seen={}; out=[]
def kind(d):
    if len(d)>=20 and d[:2]==b'\0\1' and d[4:8]==bytes.fromhex('2112a442'): return 'STUN'
    if len(d)>=12 and d[2:4] in (b'\1\0',b'\1\x20') and d[4:6]==b'\0\1' and d[6:10]==bytes(4): return 'DNS'
    if len(d)>6 and d[0]&0xc0==0xc0 and d[1:5]==b'\0\0\0\1': return 'QUIC'
    return 'scrambled'
while i+16<=len(f):
    s,u,n,_=struct.unpack('<IIII',f[i:i+16]); i+=16; p=f[i:i+n]; i+=n
    if len(p)<28 or p[0]>>4!=4: continue
    h=(p[0]&15)*4; a='.'.join(map(str,p[12:16])); b='.'.join(map(str,p[16:20]))
    if not (a.startswith('192.0.2.') or a.startswith('10.')): continue
    sp,dp=struct.unpack('>HH',p[h:h+4]); t=s+u/(1e9 if ns else 1e6)
    k=(p[9],sp,b,dp)
    if p[9]==17:
        l=seen.setdefault(k,[]); 
        if len(l)<2: l.append(kind(p[h+8:]))
        if len(l)==1: out.append((t,k))
    elif p[9]==6 and p[h+13]&2 and k not in seen: seen[k]=['SYN']; out.append((t,k))
t0=out[0][0] if out else 0
print(' '.join(f"{t-t0:.1f}:{'udp' if k[0]==17 else 'tcp'}{k[3]}:{'+'.join(seen[k])}" for t,k in out if k[3]!=53)[:3000])
