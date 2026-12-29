#!/usr/bin/env python3
"""share.py BUILD...: what share.sh had each build bring, second by second in a few pieces"""
import re,sys,glob,statistics as st
for b in sys.argv[1:]:
    R=[];S=[];M=[]
    for f in sorted(glob.glob(f'./shared/{b}-*.txt')):
        s=open(f).read(); m=re.search(r'= +([\d.]+) KB/s',s)
        if not m: continue
        R.append(float(m[1])); k=[int(x) for x in re.search(r'KB: ([\d ]+)',s)[1].split()]; S.append(k)
        m=re.search(r'mid +([\d.]+) s, 95 % +([\d.]+)',s); M.append(m.groups() if m else ('-','-'))
    if not R: continue
    n=min(map(len,S)); q=lambda a,b_: st.mean(sum(k[a:b_])/(b_-a) for k in S)
    print(f'{b:10} n {len(R):2} mean {st.mean(R):6.1f} med {st.median(R):6.1f} ({min(R):.0f}-{max(R):.0f}) sd {st.pstdev(R):.0f} | first5 {q(0,5):.0f} 5-10 {q(5,10):.0f} 10-20 {q(10,20):.0f} 20-30 {q(20,30):.0f} 30-45 {q(30,min(45,n)):.0f} | mid {M[0][0]} 95 {M[0][1]}')
