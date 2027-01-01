#!/bin/bash
# one.sh PHONE NAME [netlab's flags]: the way over QUIC with a TURN request first, alone.
# In $L: bin/phone-PHONE, bin/novra-server, bin/netlab.
v=$1; n=$2; shift 2
S='{"ways":{"firsts":[{"name":"TURN","packets":["<b 000300082112a442><r 12><b 0019000411000000>"]}]}}'
"$L/bin/netlab" -name "$n" -client "$L/bin/phone-$v" -server "$L/bin/novra-server" -kinds "${KIND:-quic-own}" -settings "$S" -net "mobile 432-35" -keep "$L/out/$n.log" "$@" 2>&1
