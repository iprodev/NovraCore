#!/usr/bin/env python3
"""plan.py FILE: what is measured, as GitHub's matrix. Each line of FILE: PHONES JOBS ROUNDS NET..., the phones by
turns on one machine (pairs.sh), each with its server, in so many jobs of so many rounds"""
import json, sys
each, hard = '-nat-each ', '-dead 0.5 -rule time -till 1.5s-4s '
up = lambda learned, flags, mb=3, runs=1: ('up.sh', learned, '%d %s %s' % (runs, mb, flags))
minute = lambda flags, learned='2,64': ('minute.sh', learned, '1 ' + flags)
nets = {
    # What he asked for with the large packets.
    'well5': up('0,5', each), 'well12': up('0,12', each), 'large5': up('0,5', each + '-large 0.45'), 'large12': up('0,12', each + '-large 0.45'),
    'small5': up('0,5', each + '-large 0.45 -large-over 1100'), 'small12': up('0,12', each + '-large 0.45 -large-over 1100'),
    'smaller12': up('0,12', each + '-large 0.45 -large-over 900'),
    # The same phone three times: it finds the size in the first.
    'kept5': up('0,5', each + '-large 0.45 -large-over 1100', runs=3), 'kept12': up('0,12', each + '-large 0.45 -large-over 1100', runs=3),
    'fresh': ('fresh.sh', '0,0', '24 ' + each + '-large 0.45'), 'freshsmall': ('fresh.sh', '0,0', '24 ' + each + '-large 0.45 -large-over 1100'),
    'freshwell': ('fresh.sh', '0,0', '8 ' + each),
    'quiet5': ('quiet.sh', '0,5', '1 ' + each), 'quiet12': ('quiet.sh', '0,12', '1 ' + each),
    'full': up('0,12', each + '-beside 2'), 'fullone': up('0,12', '-beside 2'), 'fullnew': up('0,0', each + '-beside 2'), 'loss20': up('0,12', each + '-loss 20'), 'loss30': up('0,12', each + '-up-loss 30'), 'loss10': up('0,12', each + '-loss 10'),
    'newloss30': up('0,0', each + '-up-loss 30'), 'newwell': up('0,0', each), 'newlarge': up('0,0', each + '-large 0.45'), 'newsmall': up('0,0', each + '-large 0.45 -large-over 1100'),
    'eachsmall': up('0,12', each + '-large 0.45 -large-over 1100 -large-each'),
    # A minute of chat and a page, and the networks of before; "one": a NAT that keeps the port.
    'well': minute(each), 'time': minute(each + '-rule time -till 1.5s-4s'), 'count': minute(each + '-rule count -count 67-85'), 'few': minute(each + '-rule count -count 26-36'),
    'hard': minute(each + hard), 'hardcount': minute(each + '-dead 0.5 -rule count -count 67-85'), 'chatlarge': minute(each + '-large 0.45'), 'chatsmall': minute(each + '-large 0.45 -large-over 1100'),
    'onewell': minute(''), 'onetime': minute('-rule time -till 1.5s-4s'), 'onecount': minute('-rule count -count 67-85'), 'onefew': minute('-rule count -count 26-36'), 'onehard': minute(hard),
    'chatloss': minute(each + '-loss 20'),
    # Much either way, and messages beside it.
    'upwell': minute(each + '-upload 4'), 'uptime': minute(each + '-upload 4 -rule time -till 1.5s-4s'), 'downtime': minute(each + '-download 8 -rule time -till 1.5s-4s'), 'downwell': minute(each + '-download 12'),
    'downcount': minute(each + '-download 2 -rule count -count 67-85'), 'upcount': minute(each + '-upload 1 -rule count -count 67-85'),
    'connects': ('connects.sh', '2,64', '12 2 ' + each + hard), 'connectsone': ('connects.sh', '2,64', '12 2 ' + hard),
}
out = []
for line in open(sys.argv[1]):
    f = line.split('#')[0].split()
    if not f:
        continue
    phones, jobs, rounds = f[0], int(f[1]), f[2]
    for name in f[3:]:
        net, _, kind = name.partition('/') # NET/quic-own: of one port
        script, learned, args = nets[net]
        for j in range(jobs):
            out.append({'net': '%s%s-%d' % (net, '-' + kind if kind else '', j + 1), 'v': phones, 'cmd': 'as.sh %s %s pairs.sh %s %s %s%s. %s %s' % (kind or 'hop-own', learned, script, phones, net, kind, rounds, args)})
print(json.dumps({'include': out}))
