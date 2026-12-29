#!/bin/bash
# fast.sh "BUILD ..." "RTT DOWN ..." WAY SECS: one phone, one download (or DIR=upload) over a quick line, nothing beside
cd "${LAB:-.}"
for L in $2; do IFS=/ read -r rtt rate <<<"$L"
for B in $1; do C=${B%%+*} S=${B##*+}
n=fast-$B-$rtt-$rate-$3-$RANDOM
o=$(./bin/netlab -client $PWD/bin/client-$C -server $PWD/bin/server-$S -kinds $3 -name $n -rtt ${rtt}ms -down $rate -up $rate -loss 0 -for ${4:-15}s -wait 60s -cpu -streams ${ST:-3} -${DIR:-download} 4000 2>&1)
echo "$B $rtt ms $rate Mbit $3 ${DIR:-download}: $(sed -nE 's/.* KB in +([0-9.]+) s = +([0-9.]+) KB\/s.*/\2/p' <<<"$o" | head -1 | awk '{printf "%.0f Mbit/s", $1*8/1000}') $(grep -oE 'mid [0-9.]+ s, 95 % [0-9.]+ s' <<<"$o" | head -1) $(grep -oE 'the client [0-9.]+ s, the server [0-9.]+ s in [0-9.]+ s' <<<"$o")"
done; done
