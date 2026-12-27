#!/usr/bin/env python3
"""The medians of what bbr.py wrote."""
import json, os, statistics as st, collections, sys
from pathlib import Path
R=collections.defaultdict(list); bad=[]
for l in (Path(os.environ.get('LAB_DIR','.'))/'runs.jsonl').open():
    d=json.loads(l)
    (R[(d['line'],d['dir'],d['variant'])] if 'rate' in d else bad).append(d)
md=lambda v: st.median(v) if v else float('nan')
order='loss0 loss1 loss2 loss3 far3 up90 noqueue stands ports02 ports1 one02 move1'.split()
print(f"{'line':9}{'':3}{'way':9}{'runs':>4} {'KB/s':>7} {'min':>6} {'max':>6}  {'mid s':>6} {'p95 s':>6} {'<3s %':>5} {'most':>6}  {'lost':>4} {'again':>5} {'conns':>5} {'stop':>5}  {'cpu cl':>6} {'cpu sv':>6} {'cpu/GB':>7}")
for line in order:
    for dr in 'du':
        for v in ('now','bbr','bbrreno','bbranew','tcp'):
            x=R.get((line,dr,v))
            if not x: continue
            g=lambda k: md([r[k] for r in x if k in r])
            work=md([(r['cpu_client']+r['cpu_server'])/(r['kb']/1e6) for r in x if r.get('kb') and 'cpu_client' in r])
            print(f"{line:9}{dr:3}{v:9}{len(x):4} {g('rate'):7.0f} {min(r['rate'] for r in x):6.0f} {max(r['rate'] for r in x):6.0f}  {g('mid'):6.2f} {g('p95'):6.2f} {g('within'):5.0f} {g('most'):6.1f}  {g('lost'):4.0f} {g('again'):5.0f} {g('conns'):5.0f} {g('stopped'):5.0f}  {g('cpu_client'):6.2f} {g('cpu_server'):6.2f} {work:7.1f}")
print(len(bad),'runs said nothing:',[f"{b['line']}-{b['dir']}-{b['variant']}-{b['run']}" for b in bad])
