#!/bin/bash
# limits.sh RUNS NETS KINDS CLIENT:SERVER...: how a way goes for a minute, alone and with nothing learned before,
# where the network stops each connection after so much. NETS, with commas: time (after 6 to 8 s), big (750 to 950
# packets), small (124 to 138), tiny (40 to 56), short (1.1 to 1.4 s), healthy, stands (the line stands still for 4 s
# every 30). KINDS as netlab's -kinds, with commas. OUT is the file of numbers; EXTRA goes to each run.
runs=$1 nets=$2 kinds=$3; shift 3
cd "${LAB:-/home/claude/lab}"
OUT=${OUT:-logs/limits.jsonl}
tcp="${OF:--of tcp}"
declare -A N=([time]="-rule time -till 6s-8s" [big]="-rule count $tcp -count 750-950" [small]="-rule count $tcp -count 124-138"
 [tiny]="-rule count $tcp -count 40-56" [short]="-rule time -till 1.1s-1.4s" [healthy]="" [stands]="-stands 30s/4s")
for r in $(seq "$runs"); do for n in ${nets//,/ }; do for k in ${kinds//,/ }; do for v in "$@"; do c=${v%%:*} s=${v##*:}
 echo "bin/${NETLAB:-netlab-new} -client bin/$c -server bin/$s -kinds $k ${N[$n]} -events -for ${FOR:-60s} -wait 60s -name '$n $k $c' -results $OUT -keep logs/li-$n-$k-$c-$r.log $EXTRA > logs/li-$n-$k-$c-$r.txt 2>&1"
done; done; done; done | xargs -d '\n' -P "${P:-3}" -I{} timeout 200 bash -c '{}'
python3 src/lab/limits.py "$OUT"
