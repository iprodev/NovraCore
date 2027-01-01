#!/bin/bash
# quiet.sh PHONE[+SERVER] NAME RUNS [flags]: a phone that has learned (LEARNED), and asks for something small every
# three seconds for two minutes: how many packets go either way
cd "$(dirname "$0")"; v=$1 n=$2 N=$3; shift 3
for i in $(seq "$N"); do
  d=$L/h-$n-$v-$i
  python3 prep.py "$L/learn-${KIND:-quic-own}" "$d" ${LEARNED-0 5}
  ./one.sh "$v" "$n-$v-$i" -ask-every 3s -for 120s -wait 40s -home "$d/home" -server-dir "$d/server" "$@" > "$L/out/$n-$v-$i.out"
  rm -rf "$d"
  o=$L/out/$n-$v-$i.out l=$L/out/$n-$v-$i.log
  echo "RESULT $n-$v-$i: $(grep -o '[0-9]* packets$\|[0-9]* packets;' "$o" | head -1); asked $(grep -o 'messages.*95 % [-0-9.]* s)' "$o" | tr -s ' '); silent $(grep -c "nothing comes on the server's port" "$l"), stopped $(grep -c 'the network stop' "$l")"
done
