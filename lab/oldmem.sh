#!/bin/bash
# oldmem.sh BUILD[:SERVER] RUNS MEM:COUNT[,...] AGE[,...]: a client with the memory of mem/MEM, so many seconds older, on the network it was made on. EXTRA to each run.
cd "${LAB:-.}"
b=$1 runs=$2 mems=${3//,/ } ages=${4//,/ }
c=client-${b%%:*} s=server-${b%%:*}; [[ $b == *:* ]] && s=${b##*:}
one() { # mem count age run
  n=om-$1-$3; l=logs/fi-$n$TAG-$c-$4-1; h=$(mktemp -d); cp -r mem/$1/client mem/$1/server $h/
  python3 aged.py $h/client/novra/memory.json $3
  rm -f $l.log $l.server
  timeout 600 bin/netlab-spare -client bin/$c -server bin/$s -way ${WAY:-real-true-dns} -rule count -count $2 -dark udp -events -for ${FOR:-60s} -wait 150s -name "$n $c $4" -home $h/client -server-dir $h/server -keep $l.log -keep-server $l.server $EXTRA > $l.txt 2>&1
  rm -rf $h
}
export -f one; export c s FOR WAY EXTRA TAG
for m in $mems; do for a in $ages; do for r in $(seq $runs); do printf '%s\0' "${m%%:*} ${m##*:} $a $r"; done; done; done | xargs -0 -P ${P:-4} -I{} bash -c 'set -- {}; one "$@"'
for m in $mems; do for a in $ages; do for r in $(seq $runs); do python3 src/lab/first.py om-${m%%:*}-$a$TAG $c $r 1 logs/fi-om-${m%%:*}-$a$TAG-$c-$r-1; done; done; done
