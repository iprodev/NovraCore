#!/bin/bash
# slow.sh CLIENT SERVER TAG RUNS KIND...: programs in $L/bin (netlab, the
# client, the server), and what is learned of each into $L/res-TAG.jsonl.
# The scenario is in SCENE:
#   upload   5 MB up a line of 90 KB/s, beside a message every half second
#   fast     40 MB up, and then down, a line of 60 Mbit
#   cut      as upload, every connection stopped for good 20 s after it began
#   count    each connection is stopped after 40 to 56 packets
#   bytes    one over TCP to the CDN is stopped once it brought 75 KB
#   healthy  nothing is stopped: how soon it connects
#   only     of seven ways the one over HTTP/3 begun as a call works alone, and
#            every connection is stopped each 50 s; with DARK, nothing gets
#            through at all for so long then, and each 110 s
L=${L:-/home/claude/lab}
client=$L/bin/$1 server=$L/bin/$2 tag=$3 runs=$4; shift 4
seven=ssh,reality,quic,webrtc,scrambled,xhttp,h3-stun
base="-rtt 140ms -loss 0 -down 8"
scene=${SCENE:-upload}
case $scene in
 upload)  with=("$base -up 0.72 -upload 5 -for 240s");;
 fast)    with=("-rtt 140ms -loss 0 -down 60 -up 60 -for 60s -upload 40" "-rtt 140ms -loss 0 -down 60 -up 60 -for 60s -download 40");;
 cut)     with=("$base -up 0.72 -upload 5 -for 240s -rule cut -cut-at 23s -events");;
 count)   with=("$base -up 3 -rule count -count 40-56 -for 50s -events");;
 bytes)   with=("$base -up 3 -rule bytes -bytes 75000 -for 30s -events");;
 healthy) with=("$base -up 3 -for 4s -events");;
 only)    with=("$base -up 0.72 -dark cdn-tcp,server -rule cut -cut-at 50s -cut-every 50s -for 170s -events")
          [ -n "$DARK" ] && with=("$base -up 0.72 -dark cdn-tcp,server -rule cut -cut-at 50s -cut-dark $DARK -cut-every 110s -for 260s -events")
          set -- $seven;;
esac
for r in $(seq $runs); do for k in "$@"; do for n in "${!with[@]}"; do
 echo "$L/bin/netlab -client $client -server $server -kinds $k ${with[n]} -name '$k $scene$n $tag #$r' -keep $L/logs/$scene$n-${k//,/+}-$tag-$r.log -results $L/res-$tag.jsonl $EXTRA"
done; done; done | xargs -d '\n' -P ${P:-3} -I{} timeout 400 bash -c '{} 2>&1'
