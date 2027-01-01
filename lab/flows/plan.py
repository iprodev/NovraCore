#!/usr/bin/env python3
"""plan.py: what is measured, as GitHub's matrix: each network with each version of the phone"""
import json, sys
hard = '-dead 0.5 -rule time -till 1.5s-4s'
nets = {
    'hard': ('minute', 4, hard),
    'each': ('minute', 3, hard + ' -nat-each'),
    'back': ('minute', 3, hard + ' -dead-back'),
    'deadcount': ('minute', 3, '-dead 0.5 -rule count -count 67-85'),
    'dead': ('minute', 3, '-dead 0.5'),
    'dead3': ('minute', 2, '-dead 0.3'),
    'time': ('minute', 5, '-rule time -till 1.5s-4s'),
    'count': ('minute', 5, '-rule count -count 67-85'),
    'loss': ('minute', 3, '-loss 20'),
    'uploss': ('minute', 3, '-up-loss 35'),
    'well': ('minute', 4, ''),
    'upwell': ('minute', 2, '-upload 4'),
    'upcount': ('minute', 3, '-upload 1 -rule count -count 67-85'),
    'uptime': ('minute', 3, '-upload 4 -rule time -till 1.5s-4s'),
    'downcount': ('minute', 3, '-download 2 -rule count -count 67-85'),
    'downtime': ('minute', 3, '-download 8 -rule time -till 1.5s-4s'),
    'connects': ('connects', '20 2', hard),
    'connects2': ('connects', '20 2', hard),
    'connects3': ('connects', '20 2', hard),
    'connectsback': ('connects', '20 2', hard + ' -dead-back'),
    'connectseach': ('connects', '20 2', hard + ' -nat-each'),
    'connectseach2': ('connects', '20 2', hard + ' -nat-each'),
    'connectseach3': ('connects', '20 2', hard + ' -nat-each'),
    'slow1': ('slow', '40 4', hard + ' -nat-each'),
    'slow2': ('slow', '40 4', hard + ' -nat-each'),
    'slow3': ('slow', '40 4', hard + ' -nat-each'),
    'slow4': ('slow', '40 4', hard),
    'slow5': ('slow', '40 4', hard),
    'slow6': ('slow', '40 4', hard),
    'kept1': ('kept', '60 4.9', hard + ' -nat-each'),
    'kept2': ('kept', '60 4.9', hard + ' -nat-each'),
    'kept3': ('kept', '60 4.9', hard + ' -nat-each'),
    'kept4': ('kept', '60 4.9', hard + ' -nat-each'),
    'kept5': ('kept', '60 4.9', hard + ' -nat-each'),
    'kept6': ('kept', '60 4.9', hard + ' -nat-each'),
    'connectswell': ('connects', '12 2', ''),
    'connectsshut': ('connects', '2 2', '-dead 1'),
}
only = [x for x in open(sys.argv[1]).read().split() if x] if len(sys.argv) > 1 else []
versions = [x[2:] for x in only if x.startswith('v:')] or ['108', 'new']
names = [x for x in only if not x.startswith('v:')] or [x for x in nets if not x.startswith(('slow', 'kept'))]
out = []
for n in names:
    script, runs, flags = nets[n]
    for v in versions:
        if (v == 'trace') != (script in ('slow', 'kept')) and 'trace' in versions:
            continue # the one that tells of every packet is for these alone
        out.append({'v': v, 'net': n, 'cmd': '%s.sh %s %s %s %s' % (script, v, n, runs, flags)})
print(json.dumps({'include': out}))
