# Sums the runs of a results file up, by the name before " #": python3 sum.py FILE
import json, statistics as st, sys, collections
runs = collections.OrderedDict()
for line in open(sys.argv[1]):
    r = json.loads(line)
    runs.setdefault(r["name"].split(" #")[0], []).append(r)
print(f"{'':28} runs  in time   page mid/90%   KB/s  connected  conns stopped calls")
for name, rs in runs.items():
    pages = sorted(p for r in rs for p in r["pages"])
    q = lambda f: pages[int(f * (len(pages) - 1))] if pages else -1
    print(f"{name:28} {len(rs):4}  {100*sum(r['in_time'] for r in rs)/max(1,sum(r['messages'] for r in rs)):6.1f}%  {q(.5):5.2f} /{q(.9):5.2f}  {sum(r['kb'] for r in rs)/sum(r['seconds'] for r in rs):5.1f}  {st.median(r['connected'] for r in rs):5.1f}     {st.mean(r['conns'] for r in rs):5.0f} {st.mean(r['stopped'] for r in rs):5.1f} {st.mean(r['calls'] for r in rs):5.0f}  not whole {sum(r['not_whole'] for r in rs)}  {'; '.join(r['slept'] for r in rs if r.get('slept'))}")
