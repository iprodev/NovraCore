#!/usr/bin/env python3
"""naps.py CLIENT[,CLIENT] KINDS[;KINDS] NAPS[,NAPS] TIMES [PARALLEL [netlab's options]]: the phone sleeps so long once,
20 s after it connected and 8 s after it was last used; what it took until the user was answered, and what was held
against the network. With -dozes it sleeps so long four times, as in a pocket: a second and a half awake between them,
and nobody uses it till the last is over. One line of JSON for each run goes to runs.jsonl."""
import json, os, re, subprocess, sys, tempfile, shutil, itertools
from concurrent.futures import ThreadPoolExecutor
L = os.environ.get('LAB', '/tmp/sleep')
clients, kinds, naps, times = sys.argv[1].split(','), sys.argv[2].split(';'), [int(n) for n in sys.argv[3].split(',')], int(sys.argv[4])
par = int(sys.argv[5]) if len(sys.argv) > 5 else 6
extra = sys.argv[6:]

def one(job):
    i, (n, k, nap, c) = job
    tag = f"{c}-{k.replace(',', '+')}-{nap}-{n}"
    home = tempfile.mkdtemp(prefix='slp')
    log, slog = f"{L}/logs/{tag}.log", f"{L}/logs/{tag}.server.log"
    at = 70 if '-lanes' in extra else 28
    sleeps = [(at + i * (nap + 1.5), nap) for i in range(4 if '-dozes' in extra else 1)]
    cmd = [L + '/netlab', '-client', f"{L}/bin/client-{c}", '-server', L + '/bin/server', '-kinds', k, '-name', tag, '-keep', log, '-keep-server', slog,
           '-home', home, '-sleep', ','.join(f"{a}s/{n}s" for a, n in sleeps), '-quiet-from', f"{at-8}s", '-for', f"{sum(sleeps[-1])+35:.0f}s", *extra]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    r = {'client': c, 'kinds': k, 'nap': nap, 'n': n}
    m = re.search(r'answered again ([\d.]+) s', out)
    r['again'] = float(m[1]) if m else None
    s = open(log, errors='replace').read() if os.path.exists(log) else ''
    r['stopped'] = s.count('the network stopped the connection before, not the line')
    r['counted'] = len(re.findall(r'its ways do not hold on this network|does not hold at an address|network stops|the network stopped', s)) - r['stopped']
    r['ports'] = s.count("nothing comes on the server's port any more")
    r['learned'] = sorted(set(re.findall(r'msg="((?:the network|a kind of way|beginning as|connections? |short )[^"]*)"', s)))
    tries = []
    try:
        tries = json.load(open(home + '/novra/memory.json')).get('kept', {}).get('tries') or []
    except Exception:
        pass
    r['choked'] = sum(1 for t in tries if t['try'].get('fate') == 'choked')
    r['told'] = len(tries)
    shutil.rmtree(home, ignore_errors=True)
    with open(L + '/runs.jsonl', 'a') as f:
        f.write(json.dumps(r) + '\n')
    return r

jobs = list(enumerate(itertools.product(range(times), kinds, naps, clients)))
with ThreadPoolExecutor(par) as ex:
    res = list(ex.map(one, jobs))
rows = {}
for r in res:
    rows.setdefault((r['kinds'], r['nap'], r['client']), []).append(r)
print(f"{'ways':<14}{'slept':>6} {'client':<8} {'answered again after, s':<34}{'stopped':>8}{'choked':>7}{'ports':>6}")
for (k, nap, c), rs in rows.items():
    print(f"{k:<14}{nap:>6} {c:<8} {' '.join('-' if r['again'] is None else '%.2f' % r['again'] for r in rs):<34}{sum(r['stopped'] for r in rs):>8}{sum(r['choked'] for r in rs):>7}{sum(r['ports'] for r in rs):>6}")
learned = {}
for r in res:
    for w in r['learned']:
        learned.setdefault((r['client'], w), set()).add((r['kinds'], r['nap']))
for (c, w), at in sorted(learned.items()):
    print(c, '|', w[:150], '|', sorted(at)[:6])
