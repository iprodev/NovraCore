#!/bin/bash
# runs.sh OUT TIMES "NETS" CLIENT:SERVER...: a user who chats over DNS alone, on networks of a blackout.
out=$1 times=$2 nets=$3; shift 3
cd "${LAB:-/home/claude/dns}"
declare -A N=(
 [a35]="-resolver-only a -resolver-limit 35 -chat downloads"
 [a65]="-resolver-only a -dns-line 65 -chat downloads"
 [move]="-dns-line 20-100/6s -chat downloads"
 [silent]="-dns-silences 30s/16s,90s/30s,165s/15s -dns-loss 10 -chat photo"
 [r25]="-resolver-limit 25 -chat photo"
 [dark20]="-dns-line 20,10s -chat photo"
 [free]="-chat photo"
 [freed]="-chat downloads"
 [alone]="-chat alone"
 [aalone]="-resolver-only a -resolver-limit 35 -chat alone"
 [aphoto]="-resolver-only a -resolver-limit 35 -chat photo"
 [lossy]="-dns-loss 30 -chat downloads"
 [hamrah]="-resolver-only a -dns-line soft:43,0.55 -chat downloads"
 [hamraht]="-dns-line soft:43,0.55 -chat downloads"
 [hamrahp]="-resolver-only a -dns-line soft:43,0.55 -chat photo"
)
for r in $(seq $times); do for n in $nets; do for v in "$@"; do c=${v%%:*} s=${v##*:}
echo "timeout 420 bin/${NETLAB:-netlab-dns} -client bin/client-$c -server bin/server-$s -kinds true-dns -shut itself-udp+itself-tcp+resolvers-tcp -rtt 140ms -resolver-delay 60ms -loss 0.5 -up 3 -down 12 ${N[$n]} -for ${FOR:-240s} -name '$n $c:$s' -results $out.jsonl -keep logs/$out-$n-$c-$s-$r.log -keep-server logs/$out-$n-$c-$s-$r.server > logs/$out-$n-$c-$s-$r.txt 2>&1"
done; done; done | xargs -d '\n' -P "${P:-12}" -I{} bash -c '{}'
