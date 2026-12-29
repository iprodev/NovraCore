import re,sys
from statistics import mean,median,stdev
for l in sys.stdin.read().split('=='):
    if not l.strip(): continue
    name,_,rest=l.strip().partition('\n'); v=[float(x) for x in re.findall(r'KB/s ([\d.]+) payload',rest)]; m=[float(x) for x in re.findall(r'mid ([\d.]+) gap',rest)]; s=[int(x) for x in re.findall(r'stopped (\d+)',rest)]
    if v: print(f"{name:10} n {len(v)} mean {mean(v):6.1f} +- {stdev(v)/len(v)**.5:4.1f} median {median(v):6.1f} mid {median(m):.2f} stopped {mean(s):.0f}")
