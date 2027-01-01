#!/bin/bash
# learn.sh PHONE: $L/learn, a phone and its server that have met, and a network that stops ports after a while
cd "$(dirname "$0")"; mkdir -p "$L/out"
for i in 1 2 3; do
  rm -rf "$L/learn"
  ./one.sh "$1" learn -for 20s -wait 60s -home "$L/learn/home" -server-dir "$L/learn/server" -rule time -till 1.5s-2.5s | head -1
  grep -q ports-by-way "$L/learn/home/phone/memory.json" && exit 0
done
find "$L/learn" | head -40
tail -5 "$L/out/learn.log"
echo "nothing was learned"; exit 1
