#!/bin/bash
# itself.sh OUT TIMES "NETS" CLIENT:SERVER...: the same user where the tunnel's server itself is asked, no resolver between.
out=$1 times=$2 nets=$3; shift 3
cd "${LAB:-.}"
declare -A N=(
 [d12]="-rtt 140ms -up 3 -down 12 -loss 0.2 -chat downloads"
 [d12p]="-rtt 140ms -up 3 -down 12 -loss 0.2 -chat photo"
 [d1]="-rtt 140ms -up 0.5 -down 1 -loss 0.2 -chat downloads"
 [d1p]="-rtt 140ms -up 0.5 -down 1 -loss 0.2 -chat photo"
 [d250]="-rtt 250ms -up 3 -down 12 -loss 2 -chat downloads"
 [d250p]="-rtt 250ms -up 3 -down 12 -loss 2 -chat photo"
 [dl]="-rtt 140ms -up 3 -down 12 -loss 0.2 -dns-line 100 -chat downloads"
 [dlp]="-rtt 140ms -up 3 -down 12 -loss 0.2 -dns-line 100 -chat photo"
 [ds]="-rtt 140ms -up 3 -down 12 -loss 5 -dns-silences 30s/10s,60s/20s -chat downloads"
)
for r in $(seq $times); do for n in $nets; do for v in "$@"; do c=${v%%:*} s=${v##*:}
echo "timeout 420 bin/${NETLAB:-netlab-dns} -client bin/client-$c -server bin/server-$s -kinds true-dns -direct true -shut ${SHUT:-itself-tcp+resolvers-tcp} -resolver-delay 60ms ${N[$n]} -for ${FOR:-100s} $EXTRA -name '$n $c:$s' -results $out.jsonl -keep logs/$out-$n-$c-$s-$r.log -keep-server logs/$out-$n-$c-$s-$r.server > logs/$out-$n-$c-$s-$r.txt 2>&1"
done; done; done | xargs -d '\n' -P "${P:-4}" -I{} bash -c '{}'
