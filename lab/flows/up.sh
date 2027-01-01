#!/bin/bash
# up.sh PHONE[+SERVER] NAME RUNS MB [flags]: so many MB uploaded by a phone that has learned to leave a port after
# so many packets (LEARNED, for prep.py: "SECONDS PACKETS"); with KEPT, the same phone all along
cd "$(dirname "$0")"; v=$1 n=$2 N=$3 MB=$4; shift 4
for i in $(seq "$N"); do
  d=$L/h-$n-$v-$i
  [ -n "$KEPT" ] && [ "$i" -gt 1 ] && mv "$L/h-$n-$v-$((i - 1))" "$d" || python3 prep.py "$L/learn-${KIND:-quic-own}" "$d" ${LEARNED-0 5}
  ./one.sh "$v" "$n-$v-$i" -upload "$MB" -for 120s -wait 40s -home "$d/home" -server-dir "$d/server" "$@" > "$L/out/$n-$v-$i.out"
  [ -n "$KEPT" ] && [ "$i" -lt "$N" ] || rm -rf "$d"
  o=$L/out/$n-$v-$i.out l=$L/out/$n-$v-$i.log
  echo "RESULT $n-$v-$i: $(grep -o '[0-9]* KB in *[0-9.]* s' "$o" | head -1 | tr -s ' '); messages $(grep -o 'messages *[0-9.]* %' "$o" | grep -o '[0-9.]* %'); silent $(grep -c "nothing comes on the server's port" "$l"), stopped $(grep -c 'the network stop' "$l"); $(grep -o '[0-9]* packets$\|[0-9]* packets;' "$o" | head -1) $(grep -o '[0-9]* of [0-9]* packets of more than [0-9]* bytes lost' "$o"); found $(grep -o 'smaller for a day" bytes=[0-9]*' "$l" | grep -o '[0-9]*$' | tr '\n' ' ')"
done
