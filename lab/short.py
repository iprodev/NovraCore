#!/usr/bin/env python3
"""short.py: of brief.py's lines, one line a client: connected in, KB/s, longest gap, messages within 3 s."""
import re, sys, collections
r = collections.defaultdict(list)
for l in sys.stdin:
    m = re.match(r'(\S+?)(?:-\d+)? (\S+) ([\d.-]+) KB/s \| (.*?) \| gap (\S+)(?: at ([\d.]+))? \| conn (\S+) \| (.*)', l)
    if not m: 
        if l.strip(): print('?', l.strip()[:150])
        continue
    s = re.search(r'([\d.]+) % in 3 s, mid ([\d.]+)', m.group(4))
    r[m.group(1), m.group(2)].append((m.group(3), m.group(7), m.group(5), s.group(1) if s else '-', s.group(2) if s else '-', m.group(8)))
def nums(v): return [float(x) for x in v if re.match(r'^[\d.]+$', x)]
def say(v, f='%.1f'):
    v = sorted(nums(v))
    return '-' if not v else f'{f} ({f} to {f})' % (v[len(v)//2], v[0], v[-1])
for (n, c), v in r.items():
    print(f"{n} {c}: {len(v)} runs; connected in {say([x[1] for x in v], '%.2f')} s, not {sum(x[1]=='no' for x in v)}; {say([x[0] for x in v])} KB/s; longest gap {say([x[2] for x in v])} s; in 3 s {say([x[3] for x in v])} %, mid {say([x[4] for x in v], '%.2f')} s")
