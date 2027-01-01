#!/bin/bash
# turns.sh PHONES NAME ROUNDS [flags]: minute.sh of several phones (a,b,c) by turns on one machine, so that what
# sets one machine apart from another does not tell
cd "$(dirname "$0")"; vs=${1//,/ } n=$2 N=$3; shift 3
for r in $(seq "$N"); do
  for v in $vs; do [ -x "$L/bin/phone-$v" ] && ./minute.sh "$v" "$n$r" 1 "$@"; done
  vs=$(tr ' ' '\n' <<< "$vs" | tac | tr '\n' ' ')
done
