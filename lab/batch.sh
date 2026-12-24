#!/bin/bash
# batch.sh CLIENT TAG RUNS [scenario...]: the scenarios with a client, three at a time.
client=$1 tag=$2 runs=$3; shift 3
L=/home/claude/lab
declare -A S=(
 [open]="-rule ''"
 [c40]="-rule count -count 40-56"
 [c26]="-rule count -count 26-36"
 [c16]="-rule count -count 16-24"
 [c110]="-rule count -count 110-130"
 [c40bad]="-rule count -count 40-56 -rtt 250ms -loss 3"
 [time]="-rule time -till 1.6s-2.6s"
 [stun]="-rule stun -count 16 -forget 15s"
 [stun40]="-rule stun -count 40-56 -forget 15s"
 [openbad]="-rule '' -rtt 250ms -loss 3"
 [stands]="-rule '' -stands 30s/4s"
)
for s in "$@"; do for r in $(seq $runs); do
 echo "$L/bin/netlab -client $client -server $L/bin/novra-server -name '$s $tag #$r' ${S[$s]} $EXTRA"
done; done | xargs -d '\n' -P ${P:-3} -I{} timeout 400 bash -c '{} 2>&1'
