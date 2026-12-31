#!/bin/bash
# relay.sh CLIENT SERVER TAG [netlab's options]: a phone that sleeps for 20 s of each minute, for 17 minutes, on a WebRTC way
# through the server's own TURN relay. CLIENT is one of build.py's.
L=${LAB:-/tmp/sleep} c=$1 v=$2 t=$3; shift 3
S=$(python3 -c "print(','.join(f'{40+60*i}s/20s' for i in range(16)))")
$L/netlab -client $L/bin/$c -server $L/bin/$v -kinds webrtc-relay -name "$v $t" -keep $L/logs/$v-$t.log -keep-server $L/logs/$v-$t.server.log -sleep $S -for 1020s -events "$@"
