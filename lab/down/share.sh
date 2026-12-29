#!/bin/bash
# share.sh TIMES N BUILD...: TIMES rounds of N runs at once of each build in turn, a download over QUIC (KIND) beside one over plain TCP
# on the same line, KB in each second; share.py sums them up
n=$2; t=$1; shift 2; mkdir -p shared
for r in $(seq 1 $t); do for b in "$@"; do
  for i in $(seq 1 $n); do
    ./bin/netlab -client bin/client-$b -server bin/server-$b -kinds ${KIND:-quic} -name share-$b-$i -for ${FOR:-50s} -wait 60s -rtt 100ms -down 20 -up 20 -loss 0 -beside-down 1 -download 1000 -seconds > shared/$b-$r-$i.txt 2>&1 &
  done; wait
done; done
