#!/bin/bash
# minute.sh PHONE NAME RUNS [flags]: a minute of chat and a page again and again, by a phone that has learned to
# leave a port after 2 s or 64 packets (LEARNED, for prep.py); or an upload, with -upload
cd "$(dirname "$0")"; v=$1 n=$2 N=$3; shift 3
for i in $(seq "$N"); do
  d=$L/h-$n-$v-$i
  python3 prep.py "$L/learn-${KIND:-quic-own}" "$d" ${LEARNED-2 64}
  ./one.sh "$v" "$n-$v-$i" -for 60s -wait 40s -events -home "$d/home" -server-dir "$d/server" "$@" > "$L/out/$n-$v-$i.out"
  rm -rf "$d"
  echo "RESULT $(head -1 "$L/out/$n-$v-$i.out" | cut -c1-200 | tr -s ' '); $(grep -o '[0-9]* KB in *[0-9.]* s' "$L/out/$n-$v-$i.out" | head -1 | tr -s ' '); $(grep -o '[0-9]* packets;' "$L/out/$n-$v-$i.out" | head -1) stopped $(grep -c 'the network stop' "$L/out/$n-$v-$i.log"); ports silent: $(grep -c "nothing comes on the server's port" "$L/out/$n-$v-$i.log"); $(grep -o '[0-9]* connections, [0-9]* stopped.*never answered\|[0-9]* connections, [0-9]* stopped' "$L/out/$n-$v-$i.out" | head -1)"
done
