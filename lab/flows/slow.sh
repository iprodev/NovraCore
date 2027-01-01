#!/bin/bash
# slow.sh PHONE NAME N LIMIT [flags]: N connects, each of a phone that was just prepared (prep.py), and what those
# did that took longer than LIMIT seconds: all there is in their log until then. With KEEP the phone is
# the same all along.
cd "$(dirname "$0")"; v=$1 n=$2 N=$3 most=$4; shift 4
export NETLAB_FLOWS=/tmp/novra-flows.txt
for i in $(seq "$N"); do
  d=$L/h-$n-$v${KEEP:-"-$i"}
  [ -n "$KEEP" ] && [ "$i" -gt 1 ] || python3 prep.py "$L/learn-${KIND:-quic-own}" "$d" ${LEARNED-2 64}
  s=$(./one.sh "$v" "$n-$v-$i" -for 1s -wait 30s -home "$d/home" -server-dir "$d/server" "$@" | head -1 | grep -oE 'not connected|connected in [0-9.]+ s')
  [ -n "$KEEP" ] || rm -rf "$d"
  echo "RESULT $n-$v-$i $s"
  took=$(grep -oE '[0-9.]+ s$' <<< "$s" | cut -d' ' -f1)
  if [ -z "$took" ] || python3 -c "import sys; sys.exit(0 if $took > $most else 1)"; then
    echo "SLOW $n-$v-$i $s"
    cut -c1-200 /tmp/novra-trace.txt | head -500
    cat /tmp/novra-flows.txt
  fi
  rm -f "$L/out/$n-$v-$i.log"
done
