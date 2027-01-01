#!/bin/bash
# pairs.sh SCRIPT PHONES NAME ROUNDS [args]: SCRIPT (up.sh, fresh.sh, quiet.sh, minute.sh) of several phones, each
# with its server (a+80,b+new), by turns on one machine, so that what sets one machine apart from another does not tell
cd "$(dirname "$0")"; s=$1 vs=${2//,/ } n=$3 N=$4; shift 4
for r in $(seq "$N"); do
  for v in $vs; do [ -x "$L/bin/phone-${v%+*}" ] && "./$s" "$v" "$n$r" "$@"; done
  vs=$(tr ' ' '\n' <<< "$vs" | tac | tr '\n' ' ')
done
