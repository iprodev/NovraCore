#!/bin/bash
# faults3.sh BUILD: the owner's two faults, the last time: memories of v0.90.0 of minutes, 5 hours and a day ago, DNS that comes up and carries next to nothing; 50-62 and 40-56 packets.
cd "${LAB:-.}"
export EXTRA="-shut resolvers+itself-udp" P=${P:-4} TAG=f
export WAY=real3-true-dns
./oldmem.sh $1 1 n50a:50-62,n50b:50-62,n40a:40-56,n40b:40-56 240,18000,86400
export WAY=real3r-true-dns
./oldmem.sh $1 1 r50a:50-62,r50b:50-62,r40a:40-56,r40b:40-56 240,18000,86400
echo done
