#!/usr/bin/env python3
"""brief.py: reads itself.sh's lines and prints one short line a run."""
import re, sys
cur = {}
def out():
    if cur: print(cur.get('n','?'), cur.get('kb','-'), 'KB/s |', cur.get('m','no messages'), '| gap', cur.get('gap','-'), '| conn', cur.get('conn','-'), '|', cur.get('p',''))
for l in sys.stdin:
    if 'filter:' in l: continue
    m = re.match(r'(\S+ \S+)\s+messages\s+([\d.]+) %.*connected in ([\d.]+) s', l)
    if m or 'connected in' in l or 'not connected' in l:
        out(); cur = {'n': ' '.join(l.split()[:2])}
        c = re.search(r'connected in ([\d.]+)', l); cur['conn'] = c.group(1) if c else 'no'
        continue
    m = re.search(r'=\s+([\d.]+) KB/s.*longest gap\s+([\d.]+) s at\s+([\d.]+)', l)
    if m: cur['kb'], cur['gap'] = m.group(1), m.group(2)+' at '+m.group(3); continue
    m = re.search(r'messages (\d+):\s+([\d.]+) % within 3 s, mid ([\d.]+) s, 95 % ([\d.]+) s, most ([\d.]+)', l)
    if m: cur['m'] = f'{m.group(2)} % in 3 s, mid {m.group(3)}, 95 % {m.group(4)}, most {m.group(5)}'; continue
    m = re.search(r'port 53: the server itself had (\d+) packets over UDP, (\d+) over TCP', l)
    if m: cur['p'] = f'queries {m.group(1)} udp {m.group(2)} tcp'
    r = re.findall(r'(\S+) asked (\d+)', l)
    if r: cur['p'] += ' ' + ' '.join(f'{a}:{n}' for a, n in r)
out()
