#!/bin/bash
# many.sh NAME RUNS PARALLEL CLIENT:SERVER[,...] FLAGS...: itself.sh, so many at once; one short line a run.
name=$1 runs=$2 par=$3 vs=$4; shift 4
i=0
for r in $(seq $runs); do
	./itself.sh $name-$r 1 $vs "$@" 2>&1 | python3 brief.py & i=$((i+1))
	[ $((i % par)) = 0 ] && wait
done 2>/dev/null
wait
