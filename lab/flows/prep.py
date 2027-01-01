#!/usr/bin/env python3
"""prep.py FROM TO [WITHIN-SECONDS AFTER-PACKETS [dead]]: a phone that was on the network before, and has
learned to leave its ports after so long, or so many packets; or nothing, without them; and, with dead,
that many a flow is dead from its beginning"""
import datetime, json, shutil, sys
frm, to = sys.argv[1:3]
shutil.rmtree(to, ignore_errors=True)
shutil.copytree(frm, to)
f = to + '/home/phone/memory.json'
j = json.load(open(f))
now = datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
ways = j['kept'].get('ports-by-way', {})
if len(sys.argv) > 3:
    within, after = float(sys.argv[3]), int(sys.argv[4])
    for net in ways:
        for w in ways[net]:
            l = {'known': 2, 'calls': 2, 'stops': [{'at': now, 'packets': after * 3 or 500, 'lived': int(within * 2e9) or 30000000000}] * 2}
            if within:
                l['within'] = int(within * 1e9)
            if after:
                l['after'] = after
            ways[net][w] = l
    if 'dead' in sys.argv[5:]:
        j['kept']['dead-flows'] = {net: {'at': now} for net in ways}
else:
    j['kept'].pop('ports-by-way', None)
j['kept'].pop('tries', None)
json.dump(j, open(f, 'w'))
