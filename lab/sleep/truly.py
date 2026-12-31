#!/usr/bin/env python3
"""truly.py CLIENT[,CLIENT] TIMES [PARALLEL [NETWORK,...]]: networks that do stop connections, a client that sleeps on them
for 100 s in the middle and one that does not: what each counted, learned and carried. One line of JSON for each run goes
to truly.jsonl."""
import json, os, re, subprocess, sys, tempfile, shutil, itertools
from concurrent.futures import ThreadPoolExecutor
L = os.environ.get('LAB', '/tmp/sleep')
clients, times = sys.argv[1].split(','), int(sys.argv[2])
par = int(sys.argv[3]) if len(sys.argv) > 3 else 8
only = sys.argv[4].split(',') if len(sys.argv) > 4 else None
NETS = {
    'tcp300': (['-rule', 'count', '-count', '280-340', '-of', 'tcp'], ['tls', 'cdn', 'ssh']),
    'tcp3000': (['-rule', 'count', '-count', '2600-3200', '-of', 'tcp'], ['tls', 'cdn', 'reality']),
    'udp48': (['-rule', 'count', '-count', '40-56'], ['quic', 'h3-stun']),
    'stun16': (['-rule', 'stun', '-count', '16', '-forget', '15s'], ['quic', 'h3-stun']),
    'time20': (['-rule', 'time', '-till', '18s-24s'], ['tls', 'cdn', 'quic']),
}

def one(job):
    i, (n, (net, k), nap, c) = job
    tag = f"truly-{c}-{net}-{k}-{nap}-{n}"
    home = tempfile.mkdtemp(prefix='slp')
    log = f"{L}/logs/{tag}.log"
    cmd = [L + '/netlab', '-client', f"{L}/bin/client-{c}", '-server', L + '/bin/server', '-kinds', k, '-name', tag, '-keep', log, '-home', home, *NETS[net][0]]
    cmd += ['-sleep', f"60s/{nap}s", '-for', f"{120+nap}s"] if nap else ['-for', '120s']
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    r = {'client': c, 'net': net, 'kinds': k, 'nap': nap, 'n': n, 'out': out[:1500]}
    m = re.search(r'messages\s+([\d.]+) %', out); r['messages'] = float(m[1]) if m else None
    m = re.search(r'pages (\d+)', out); r['pages'] = int(m[1]) if m else None
    s = open(log, errors='replace').read() if os.path.exists(log) else ''
    r['stopped'] = s.count('the network stopped the connection before, not the line')
    r['ports'] = s.count("one of the server's ports was stopped") + s.count('the network stopped a port')
    r['slept'] = s.count('the device slept')
    r['learned'] = sorted(set(re.findall(r'msg="((?:the network|a kind of way|beginning as|ports|short )[^"]*)"', s)))
    tries = []
    try:
        tries = json.load(open(home + '/novra/memory.json')).get('kept', {}).get('tries') or []
    except Exception:
        pass
    r['choked'] = sum(1 for t in tries if t['try'].get('fate') == 'choked')
    shutil.rmtree(home, ignore_errors=True)
    with open(L + '/truly.jsonl', 'a') as f:
        f.write(json.dumps(r) + '\n')
    return r

cases = [(net, k) for net, (_, kinds) in NETS.items() if not only or net in only for k in kinds]
jobs = list(enumerate(itertools.product(range(times), cases, [0, 100], clients)))
with ThreadPoolExecutor(par) as ex:
    res = list(ex.map(one, jobs))
rows = {}
for r in res:
    rows.setdefault((r['net'], r['kinds'], r['nap'], r['client']), []).append(r)
print(f"{'network':<9}{'ways':<9}{'slept':>5} {'client':<7}{'messages %':<18}{'pages':<12}{'stopped':<10}{'choked':<10}")
for (net, k, nap, c), rs in rows.items():
    j = lambda f: ' '.join('-' if r[f] is None else str(r[f]) for r in rs)
    print(f"{net:<9}{k:<9}{nap:>5} {c:<7}{j('messages'):<18}{j('pages'):<12}{j('stopped'):<10}{j('choked'):<10}")
learned = {}
for r in res:
    for w in r['learned']:
        learned.setdefault(w, {}).setdefault(r['client'], []).append((r['net'], r['kinds'], r['nap']))
for w, by in sorted(learned.items()):
    print({c: len(at) for c, at in by.items()}, '|', w[:170])
