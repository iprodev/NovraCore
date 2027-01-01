#!/bin/bash
# learn.sh PHONE: $L/learn-KIND, a phone and its server that have met, and a network that stops ports after a while
cd "$(dirname "$0")"; mkdir -p "$L/out"; to=$L/learn-${KIND:-quic-own}
for i in 1 2 3; do
  rm -rf "$to"
  ./one.sh "$1" learn -for 20s -wait 60s -home "$to/home" -server-dir "$to/server" -rule time -till 1.5s-2.5s | head -1
  grep -q ports-by-way "$to/home/phone/memory.json" && exit 0
done
find "$to" | head -40
tail -5 "$L/out/learn.log"
echo "nothing was learned"; exit 1
