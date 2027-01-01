#!/bin/bash
# connects.sh PHONE NAME N SECONDS [flags]: so many connects one after another, each kept for so long, by a phone
# that has learned to leave a port after 2 s or 64 packets
cd "$(dirname "$0")"; v=$1 n=$2 N=$3 S=$4; shift 4
d=$L/h-$n-$v; out=$L/out/$n-$v.txt
python3 prep.py "$L/learn-${KIND:-quic-own}" "$d" ${LEARNED-2 64}; : > "$out"
for i in $(seq "$N"); do
  ./one.sh "$v" "$n-$v-$i" -for "${S}s" -wait 30s -home "$d/home" -server-dir "$d/server" "$@" | head -1 >> "$out"
done
python3 - "$out" "$n-$v" <<'P'
import re, sys
t = open(sys.argv[1]).read().splitlines()
ok = sorted(float(m[1]) for l in t if (m := re.search(r'connected in ([\d.]+) s', l)))
print('RESULT %s: %d of %d connected; mid %.1f s, mean %.1f s, latest %.1f s; %s' % (sys.argv[2], len(ok), len(t), ok[len(ok) // 2] if ok else 0, sum(ok) / max(len(ok), 1), ok[-1] if ok else 0, ' '.join('%.1f' % x for x in ok)))
P
# What the slow ones did.
for i in $(seq "$N"); do
  if sed -n "${i}p" "$out" | grep -qE 'not connected|connected in ([4-9]|[0-9]{2,})\.'; then
    echo "SLOW $n-$v-$i: $(sed -n "${i}p" "$out" | grep -oE 'not connected.*|connected in [0-9.]+ s')"
    cut -c12-330 "$L/out/$n-$v-$i.log" | head -40
  fi
done
