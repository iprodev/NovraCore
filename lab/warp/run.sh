#!/bin/bash
# run.sh NAME(core-warp|scratch107|...) LABEL "what": one measurement of a tunnel to WARP.
v=$1; n=$2; what=$3
d=/home/claude/core-warp; [ "$v" = scratch107 ] && d=/home/claude/scratch107
cd $d/internal/engine
NOVRA_KEEP=/home/claude/lab/warp/$v-$n.log NOVRA_WARP="$what" /home/claude/bin/warp-$v.test -test.run 'TestMeasureWARP$' -test.v -test.timeout 30m > /home/claude/lab/warp/$v-$n.out 2>&1
grep -E "connected in|failed after|FAIL|PASS|panic" /home/claude/lab/warp/$v-$n.out | grep -v "^PASS\|^FAIL" | sed -E 's/^ *zz_measure_test.go:[0-9]+: //' | cut -c1-900
