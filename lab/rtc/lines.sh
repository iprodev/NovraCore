#!/bin/bash
# lines.sh CLIENT RUNS OLD NEW: a download over many lines, by two builds in turn (bin/rtclab-OLD and -NEW)
c=$1 n=$2 o=$3 w=$4
one() { local name=$1; shift; for v in $o $w; do printf '%-34s ' "$name"; timeout 500 ./bin/rtclab-$v -label $v -client $c -runs $n -q "$@"; done; }
for l in 0 2 5 10; do one "10 Mbit, 100 ms, $l %" -loss $l; done
one "the same through a relay, 5 %" -relay -loss 5
one "40 KB/s, 230 ms, 2 %" -rate 40 -rtt 230ms -loss 2 -size 524288
one "60 Mbit, 60 ms, 0.5 %" -rate 7500 -rtt 60ms -loss 0.5 -size 20971520
one "2 Mbit, what is over thrown away" -rate 250 -queue 5ms -loss 0 -size 2097152
one "10 Mbit, no queue" -rate 1250 -queue 5ms -loss 0 -size 5242880
one "12 and 0.7 Mbit, 0.2 %" -rate 1500 -up 90 -loss 0.2 -size 10485760
one "20 Mbit, 250 ms, 3 %" -rate 2500 -rtt 250ms -loss 3 -size 2097152
one "40 Mbit, 20 ms" -rate 5000 -rtt 20ms -loss 0 -size 20971520
one "10 Mbit, 2 %, stands 2 s of 12" -rate 1250 -loss 2 -stands 12s/2s -size 4194304
one "1 Mbit, 300 ms, a second of queue" -rate 125 -rtt 300ms -loss 1 -queue 1s -size 1048576
one "10 Mbit, 20 %" -rate 1250 -loss 20 -size 524288
