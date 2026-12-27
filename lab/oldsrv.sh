#!/bin/bash
# oldsrv.sh CLIENT:SERVER TIMES MEM:COUNT[,...] AGE: a client with the memory of mem/MEM, so many seconds older, on the network it was made on, so many times in a row with what it keeps. WAY, EXTRA as oldmem.sh.
cd "${LAB:-.}"
c=${1%%:*} s=${1##*:} times=$2 mems=${3//,/ } a=$4
one() { # mem count
  h=$(mktemp -d); cp -r mem/$1/client mem/$1/server $h/
  python3 aged.py $h/client/novra/memory.json $a
  for r in $(seq $times); do
    l=logs/fi-os-$1-$a$TAG-$c-$s-$r-1; rm -f $l.log $l.server
    timeout 600 bin/netlab-spare -client bin/$c -server bin/$s -way ${WAY:-real-true-dns} -rule count -count $2 -dark udp -events -for ${FOR:-40s} -wait 150s -name "os-$1 $c $r" -home $h/client -server-dir $h/server -keep $l.log -keep-server $l.server $EXTRA > $l.txt 2>&1
  done
  rm -rf $h
}
export -f one; export c s times a FOR WAY EXTRA TAG
for m in $mems; do printf '%s\0' "${m%%:*} ${m##*:}"; done | xargs -0 -P ${P:-4} -I{} bash -c 'set -- {}; one "$@"'
for m in $mems; do for r in $(seq $times); do python3 src/lab/first.py os-${m%%:*}-$a$TAG "$c:$s" $r 1 logs/fi-os-${m%%:*}-$a$TAG-$c-$s-$r-1; done; done
