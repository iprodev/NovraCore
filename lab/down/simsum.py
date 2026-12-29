#!/usr/bin/env python3
"""simsum.py SEEDS [ONLY]: the simulation over so many seeds, each case's medians."""
import os,re,subprocess,sys,collections,statistics as st
seeds=sys.argv[1]; env={**os.environ,'SIM':seeds,'GOWORK':'off'}
if len(sys.argv)>2: env['SIMONLY']=sys.argv[2]
r=subprocess.run(['go','test','./internal/session','-count=1','-run','TestSimAll','-v'],cwd=os.environ.get('SIMDIR','.'),capture_output=True,text=True,env=env)
C=collections.OrderedDict()
for l in r.stdout.splitlines():
    m=re.match(r'(\S+)\s+messages\s+([\d.]+) % <3 s, mid\s+([\d.]+), 95 %\s+([\d.]+) \| fresh\s+([\d.]+) % <8 s, mid\s+([\d.]+), 95 %\s+([\d.]+) \| down\s+([\d.]+) up\s+([\d.]+) KB/s(?: lows \[(\d+) (\d+)\])?',l)
    if m: C.setdefault(m[1],[]).append([float(x or 0) for x in m.groups()[1:]])
    elif 'panic' in l or 'FAIL' in l or '.go:' in l: print(l[:200])
for c,v in C.items():
    q=[st.median(x) for x in zip(*v)]; lo=[min(x) for x in zip(*v)]; hi=[max(x) for x in zip(*v)]
    print(f'{c:13} msg {q[0]:5.1f} % (least {lo[0]:5.1f}) mid {q[1]:6.2f} 95 % {q[2]:6.2f} | fresh {q[3]:5.1f} % mid {q[4]:6.2f} 95 % {q[5]:6.2f} | down {q[6]:7.1f} ({lo[6]:.0f}-{hi[6]:.0f}) up {q[7]:6.1f} ({lo[7]:.0f}-{hi[7]:.0f}) lows {q[8]:.0f}/{q[9]:.0f}')
