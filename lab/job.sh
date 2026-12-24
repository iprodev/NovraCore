#!/bin/bash
# job.sh "SCENARIO VERSION RUN": one run of the table.
L=/home/claude/lab
read s v r <<< "$1"
declare -A S=(
 [open]="-rule="
 [c40]="-rule count -count 40-56"
 [c26]="-rule count -count 26-36"
 [c16]="-rule count -count 16-24"
 [c110]="-rule count -count 110-130"
 [c40bad]="-rule count -count 40-56 -rtt 250ms -loss 3"
 [time]="-rule time -till 1.6s-2.6s"
 [stun]="-rule stun -count 16 -forget 15s"
 [stun40]="-rule stun -count 40-56 -forget 15s"
 [openbad]="-rule= -rtt 250ms -loss 3"
 [stands]="-rule= -stands 30s/4s"
 [w-open]="-way cdn -rule="
 [w-openbad]="-way cdn -rule= -rtt 250ms -loss 3"
 [w-name40]="-way cdn -rule name -count 40"
 [w-name6]="-way cdn -rule name -count 6"
 [w-name12]="-way cdn -rule name -count 12"
 [w-chess]="-way cdn -rule name -count 40 -names www.chess.com"
 [w-reset]="-way cdn -resets cdn.lab.test"
 [w-near]="-way cdn -resets cdn.lab.test -hops 2 -filter-at 1"
 [w-name40bad]="-way cdn -rule name -count 40 -rtt 250ms -loss 3"
 [b-open]="-way both -rule="
 [b-name40]="-way both -rule name -count 40"
)
timeout 400 $L/bin/netlab -client $L/bin/novra-$v -server $L/bin/novra-server -name "$s $v #$r" ${S[$s]} $EXTRA >/dev/null 2>&1
