#!/bin/bash
# names.sh: the way over DNS by turns of two builds, bin/client-A and bin/server-A beside
# bin/client-B and bin/server-B, with and without a filter that goes by the letters of the
# names (-letters): the server itself over UDP alone, the resolvers over UDP alone, and a
# network where all is open. A run's lines go to all.log, for names.py.
#	names.sh A B
A=$1 B=$2
one() { # NAME RUN BUILD FLAGS...
	local n=$1 i=$2 v=$3; shift 3
	timeout 300 bin/netlab -client bin/client-$v -server bin/server-$v -kinds true-dns -direct true -name "$n $v" -keep logs/$n-$v-$i.log -keep-server logs/$n-$v-$i-srv.log "$@" 2>&1 | grep -v "measured by\|filter:" | tee -a all.log
}
D="-shut resolvers+itself-tcp" R="-shut itself-udp+itself-tcp+resolvers-tcp"
for i in 1 2 3 4 5; do for v in $A $B; do
	one straight-down $i $v $D -download 1000 -for 30s
	one straight-down-letters $i $v $D -download 1000 -for 30s -letters socket
	one straight-up $i $v $D -upload 1000 -for 30s
	one straight-up-letters $i $v $D -upload 1000 -for 30s -letters socket
done; done
for i in 1 2 3 4 5 6; do for v in $A $B; do
	one resolvers-down $i $v $R -download 1000 -for 45s
	one resolvers-down-letters $i $v $R -download 1000 -for 45s -letters phone
	one resolvers-up $i $v $R -upload 1000 -for 45s
	one resolvers-up-letters $i $v $R -upload 1000 -for 45s -letters phone
done; done
for i in 1 2 3 4 5; do for v in $A $B; do
	one open-down $i $v -download 1000 -for 30s
	one open-up $i $v -upload 1000 -for 30s
done; done
for i in $(seq 40); do for v in $A $B; do one open-connect $i $v -idle -for 2s; done; done
