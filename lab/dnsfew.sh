#!/bin/bash
# dnsfew.sh BUILD RUNS: every way on, UDP closed, a way over DNS that carries, and TCP stopped after 22 to 28, 28 to 34, 34 to 40 and 40 to 56 packets.
export P=${P:-4}; b=$1 r=${2:-4}
cd "${LAB:-.}"
f() { n=$1 r=$2; shift 2; bash src/lab/first.sh "$n" $r client-$b:server-$b "$@"; }
f dns22 $r -way real-true-dns -rule count -of tcp -count 22-28 -dark udp -for 60s
f dns28 $r -way real-true-dns -rule count -of tcp -count 28-34 -dark udp -for 60s
f dns34 $r -way real-true-dns -rule count -of tcp -count 34-40 -dark udp -for 60s
f dns40 $r -way real-true-dns -rule count -of tcp -count 40-56 -dark udp -for 40s
echo done
