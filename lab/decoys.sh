#!/bin/bash
# decoys.sh RUNS NET CLIENT:SERVER...: a CDN with eight addresses, each in a network of its own, 13 quiet routers away, where the filter resets its name, and
# those of the first three decoys, so that a decoy goes to all of them: how many arrived there, whether decoys were turned off, and how many first packets
# measured how far it is. NET: full (something else fills 95 % of the line up), over (it wants 110 %), empty (2 % is lost), few (50 connections a second may be begun),
# always (a decoy arrives at the second address whatever it goes through), plain.
runs=$1 net=$2; shift 2
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
declare -A N=([plain]="-loss 0" [full]="-loss 0 -filled 0.95" [over]="-loss 0 -filled 1.1" [beside]="-loss 0 -beside 1" [beside4]="-loss 0 -beside 4" [empty]="-loss 2" [few]="-loss 0 -syn-rate 50" [always]="-loss 0 -always 2")
stop="${STOP:-cdn.lab.test,chatgpt.com,www.chess.com,auth.vercel.com}"
for r in $(seq $runs); do for v in "$@"; do c=${v%%:*} s=${v##*:}
 rm -f logs/de-$net-$c-$r.log logs/de-$net-$c-$r.txt
 echo "bin/${NETLAB:-netlab-new} -client bin/$c -server bin/$s -kinds ${KIND:-cdn} -forms whole,decoy -resets $stop -cdns 8 -cdn-list 37 -hops 13 -says=false -rtt ${RTT:-100ms} -up 0.72 -down 12 ${N[$net]} -for ${FOR:-1s} -wait ${WAIT:-60s} -name '$net $c' -keep logs/de-$net-$c-$r.log $EXTRA > logs/de-$net-$c-$r.txt 2>&1"
done; done | xargs -d '\n' -P ${P:-4} -I{} timeout 150 bash -c '{}'
python3 - "$runs" "$net" "$@" <<'PY'
import re,sys,statistics,datetime
runs,net,vs=int(sys.argv[1]),sys.argv[2],sys.argv[3:]
def t(s): return datetime.datetime.fromisoformat(s.replace('Z','+00:00')).timestamp()
for v in vs:
    c=v.split(':')[0]; arrived=off=one=bad=no=0; syns=[]; most=[]; took=[]; first=[]; far={}
    for r in range(1,runs+1):
        txt=open(f'logs/de-{net}-{c}-{r}.txt').read()
        try: log=open(f'logs/de-{net}-{c}-{r}.log').read()
        except OSError: log=''
        m=re.search(r'(\d+) decoys arrived',txt); a=int(m[1]) if m else 0
        arrived+=a; bad+=a>0
        off+='no decoy goes on this network' in log; one+='no decoy goes to one address' in log
        if m:=re.search(r'measured by (\d+) first packets, (\d+) at the most',txt): syns.append(int(m[1])); most.append(int(m[2]))
        if m:=re.search(r'connected in ([0-9.]+) s',txt): took.append(float(m[1]))
        else: no+=1
        at=[t(x) for x in re.findall(r'time=(\S+) level=DEBUG msg="trying a chain" chain=1',log)[:1]]
        went=[t(x) for x in re.findall(r'time=(\S+) level=INFO msg="a decoy went ahead',log)[:1]]
        if at and went: first.append(went[0]-at[0])
        for f in re.findall(r'for a decoy" routers=(\d+)',log): far[int(f)]=far.get(int(f),0)+1
    mid=lambda x: statistics.median(x) if x else float('nan')
    print(f'{net:7s} {c:12s} {runs} runs: decoys arrived {arrived}, in {bad} runs; off {off}, at one address {one}; not connected {no}; connected in {mid(took):.2f} s (most {max(took,default=0):.2f}), a decoy answered after {mid(first):.2f} s; first packets {mid(syns):.0f} (most {max(syns,default=0)}), {max(most,default=0)} in a second; routers {dict(sorted(far.items()))}')
PY
