"""What limits.sh's runs say: for each network, way and client, over all its runs."""
import json, statistics, sys

rows = {}
for line in open(sys.argv[1]):
    d = json.loads(line)
    rows.setdefault(tuple(d['name'].split()), []).append(d)
print(f"{'net':8s}{'way':10s}{'client':13s}{'runs':>4s}  {'in 3 s, %':16s} {'page, s':14s} {'conns':10s} {'stopped':12s} {'longest wait after the first was stopped, s'}")
span = lambda v, f='%.0f': (f % min(v)) if f % min(v) == f % max(v) else f % min(v) + ' to ' + f % max(v)
for (net, way, client), ds in sorted(rows.items()):
    share = [100 * d['in_time'] / max(d['messages'], 1) for d in ds]
    pages = [statistics.median(d['pages']) if d['pages'] else 99 for d in ds]
    longest = []
    for d in ds:
        # The first two stopped may be of one session's two connections.
        first = next(iter(d['stops']), None)
        waits = [w if w >= 0 else 60 for at, w in zip(d['sent'], d['waits']) if first is None or at > first + 3]
        longest.append(max(waits, default=0))
    print(f"{net:8s}{way:10s}{client:13s}{len(ds):4d}  {span(share, '%.1f'):16s} {span(pages, '%.1f'):14s} {span([d['conns'] for d in ds]):10s} {span([d['stopped'] for d in ds]):12s} {span(longest, '%.1f')}   not whole {sum(d['not_whole'] for d in ds)}" + (f"  turned away {sum(d.get('turned', 0) for d in ds)}" if any(d.get('turned') for d in ds) or '+most' in way else ''))
