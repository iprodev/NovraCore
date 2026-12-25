#!/bin/bash
# moves.sh RUNS WAY CLIENT:SERVER...: how a session in use fares whose way straight to the server is stopped later on, with all ways on:
# the share of the messages answered, a page's time, and how long nothing came at a stretch.
runs=$1 way=$2; shift 2
cd "${LAB:-.}" # where bin/ has netlab-new, and the clients and servers built
declare -A N=([s300]="-rule count -of server-tcp -count 300-400" [s700]="-rule count -of server-tcp -count 700-900" [tcp300]="-rule count -of tcp -count 300-400" [time]="-rule time -of server-tcp -till 12s-15s" [open]="")
for r in $(seq $runs); do for v in "$@"; do c=${v%%:*} s=${v##*:}; for n in ${NETS:-s300 s700 tcp300 time open}; do
 rm -f logs/mv-$way-$n-$c-$r.log
 echo "bin/netlab-new -client bin/$c -server bin/$s -way $way ${N[$n]} -loss ${LOSS:-0.2} -rtt ${RTT:-140ms} -for ${FOR:-100s} -wait 60s -name '$way|$n|$c' -keep logs/mv-$way-$n-$c-$r.log $EXTRA"
done; done; done | xargs -d '\n' -P ${P:-3} -I{} timeout 220 bash -c '{} 2>&1 | grep -E "messages|not connected"'
