#!/bin/bash
# mkmem.sh NAME CLIENT:SERVER COUNT: what a client keeps after four minutes on a network that stops every connection after so many packets, port 53's too, UDP closed.
cd "${LAB:-.}"
n=$1 c=${2%%:*} s=${2##*:} d=mem/$1; mkdir -p $d/client $d/server
timeout 500 bin/netlab-spare -client bin/$c -server bin/$s -way ${WAY:-real-true-dns} -rule count -count $3 -dark udp -events -for ${FOR:-240s} -wait 150s -name "$n" -home $PWD/$d/client -server-dir $PWD/$d/server -keep $d/log $EXTRA > $d/txt 2>&1
head -1 $d/txt
