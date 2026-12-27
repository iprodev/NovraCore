# names.py [all.log]: what names.sh wrote, a line for each kind of run and build.
import collections, re, statistics as st, sys
rows, conn, failed = collections.OrderedDict(), collections.OrderedDict(), collections.Counter()
for l in open(sys.argv[1] if len(sys.argv) > 1 else 'all.log'):
    if m := re.match(r'(\S+) (\S+)\s+(\d+) KB in\s+([\d.]+) s =\s+([\d.]+) KB/s', l):
        rows.setdefault((m[1], m[2]), []).append(float(m[5]))
    elif m := re.match(r'(\S+) (\S+)\s+messages.*connected in ([\d.]+) s', l):
        conn.setdefault((m[1], m[2]), []).append(float(m[3]))
    elif m := re.match(r'(\S+) (\S+)\s+not connected', l):
        failed[m[1], m[2]] += 1
for k, v in rows.items():
    print(f'{k[0]:24} {k[1]:6} n={len(v)} mean {st.mean(v):7.1f} median {st.median(v):7.1f} KB/s ', ' '.join(f'{x:.0f}' if x > 20 else f'{x:.1f}' for x in v))
for k, v in conn.items():
    v.sort()
    print(f'connected {k[0]:24} {k[1]:6} n={len(v)} mean {st.mean(v):.2f} median {st.median(v):.2f} 90% {v[int(.9*(len(v)-1))]:.2f} most {v[-1]:.2f} s')
print('not connected', {f'{a} {b}': n for (a, b), n in failed.items()})
