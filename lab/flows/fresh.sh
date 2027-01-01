#!/bin/bash
# fresh.sh PHONE[+SERVER] NAME N [flags]: N connects, each by a phone that knows nothing
cd "$(dirname "$0")"; v=$1 n=$2 N=$3; shift 3
out=$L/out/$n-$v.txt; : > "$out"
for i in $(seq "$N"); do
  rm -rf "$L/h-$n-$v"; mkdir -p "$L/h-$n-$v"; cp -r "$L/learn-${KIND:-quic-own}/server" "$L/h-$n-$v/server"
  ./one.sh "$v" "$n-$v" -for 300ms -wait 30s -home "$L/h-$n-$v/home" -server-dir "$L/h-$n-$v/server" "$@" | head -1 >> "$out"
  # The log of one that took long stays.
  tail -1 "$out" | grep -qE 'not connected|connected in ([3-9]|[0-9]{2,})\.' && cp "$L/out/$n-$v.log" "$L/out/$n-$v-slow$i.log"
done
rm -rf "$L/h-$n-$v"
python3 - "$out" "$n-$v" <<'P'
import re, sys
t = open(sys.argv[1]).read().splitlines()
ok = sorted(float(m[1]) for l in t if (m := re.search(r'connected in ([\d.]+) s', l)))
print('RESULT %s: %d of %d connected; mid %.2f s, latest %.2f s; %s' % (sys.argv[2], len(ok), len(t), ok[len(ok) // 2] if ok else 0, ok[-1] if ok else 0, ' '.join('%.1f' % x for x in ok)))
P
# What the slowest did.
for l in "$L/out/$n-$v"-slow*.log; do
  [ -s "$l" ] || continue
  i=${l##*slow}; s=$(sed -n "${i%.log}p" "$out" | grep -oE 'not connected|connected in [0-9.]+ s')
  grep -qE 'not connected|in ([6-9]|[0-9]{2,})\.' <<< "$s" && { echo "SLOW $n-$v-${i%.log} $s"; cut -c12-400 "$l" | head -60; }
done
exit 0
