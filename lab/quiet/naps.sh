#!/bin/bash
# naps.sh SERVER TAG [netlab's options]: a phone that sleeps for 20 s of each minute, for 17 minutes, on a way through the server's own relay
L=/home/claude/relay v=$1 t=$2; shift 2
S=$(python3 -c "print(','.join(f'{40+60*i}s/20s' for i in range(16)))")
$L/netlab -client $L/bin/client-107 -server $L/bin/server-$v -kinds webrtc-relay -name "$v $t" -keep $L/logs/$v-$t.log -keep-server $L/logs/$v-$t.server.log -sleep $S -for 1020s -events "$@" > $L/logs/$v-$t.out 2>&1
