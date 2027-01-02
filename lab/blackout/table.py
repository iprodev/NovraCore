# table.py FILE...: what the runs of runs.sh came to, by network and version
import json,sys,statistics as st
rows={}
order=[]
for f in sys.argv[1:]:
    for l in open(f):
        r=json.loads(l)
        if 'files' not in r: continue
        n,v=r['name'].split(' ',1)
        if (n,v) not in rows: order.append((n,v))
        rows.setdefault((n,v),[]).append(r)
order.sort(key=lambda k:(k[0],))
last=None
for k in order:
    rs=rows[k]
    w=sorted(x if x>=0 else 999 for r in rs for x in r['waits'])
    ms=sum(r['messages'] for r in rs); ok=sum(r['in_time'] for r in rs)
    f=lambda key: sum(r[key] for r in rs)
    never=sum(1 for x in w if x==999)
    fin=[x for x in w if x<999]
    if last and last!=k[0]: print()
    last=k[0]
    tk=sorted(x for r in rs for x in (r.get('took') or []))
    print(f"{k[0]:7} {k[1]:16} x{len(rs)} msg<5s {ok:3}/{ms:<3} mid {w[len(w)//2]:6.1f} max {max(fin) if fin else 0:6.1f} never {never:2} | files {f('files')/len(rs):4.1f} | progs {f('worked'):3}/{f('programs'):<3} mid {tk[len(tk)//2] if tk else 0:4.1f} | down {f('down_kb_s')/len(rs):5.1f} | photos {f('photos')/len(rs):4.1f} parts {f('parts')/len(rs):4.1f} up {f('up_kb_s')/len(rs):5.2f} | closed {f('closed')/len(rs):4.1f}")
