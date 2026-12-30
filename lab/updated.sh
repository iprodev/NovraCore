#!/bin/bash
# updated.sh RUNS KIND NEW...: a phone whose app was OLD (v105) on the network only decoys pass, for FIRST seconds, and is then updated: how soon NEW is connected there with what OLD left it. Each NEW gets a copy of the same phone.
runs=$1 kind=$2; shift 2; B=${LAB:-.}/bin OLD=${OLD:-v105} S=${S:-v105}
one() { r=$1 kind=$2; shift 2; d=$(mktemp -d /tmp/after.XXXX)
 mkdir $d/home $d/server
 net="-kinds $kind -forms whole,decoy,split -resets cdn.lab.test -cdns ${CDNS:-33} -hops 13 -says=false -dark server,cdn-udp -loss 0 -rtt 100ms -for 3s"
 n=after-$kind-$OLD-$r
 timeout 200 $B/netlab -client $B/client-$OLD -server $B/server-$S $net -wait ${FIRST:-45s} -name $n -home $d/home -server-dir $d/server -keep logs/$n.log > logs/$n.txt 2>&1
 cp -r $d/home logs/home-$n 2>/dev/null
 for v in "$@"; do rm -rf $d/h-$v $d/s-$v; cp -r $d/home $d/h-$v; cp -r $d/server $d/s-$v; sed -i "s#$d/server#$d/s-$v#g" $d/s-$v/config.json
  m=after-$kind-$OLD-then-$v-$r
  timeout 200 $B/netlab -client $B/client-$v -server $B/server-$S $net -wait ${THEN:-60s} -name $m -home $d/h-$v -server-dir $d/s-$v -keep logs/$m.log > logs/$m.txt 2>&1
  echo "$kind $r $OLD: $(grep -oE 'connected in [0-9.]+ s|not connected in [^:]*' logs/$n.txt | head -1); then $v: $(grep -oE 'connected in [0-9.]+ s|not connected in [^:]*' logs/$m.txt | head -1); over $(grep -oE 'chain="relay > [^ ]+' logs/$m.log | tail -1); routers $(grep -oE 'routers=[0-9]+' logs/$m.log | sort | uniq -c | tr -s ' \n' ' ')"
 done
 rm -rf $d; }
export -f one; export B OLD S FIRST THEN CDNS
seq $runs | xargs -P ${P:-4} -I{} bash -c "one {} $kind $*"
