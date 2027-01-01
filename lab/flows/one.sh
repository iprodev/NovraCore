#!/bin/bash
# one.sh PHONE[+SERVER] NAME [netlab's flags]: the way over QUIC with a TURN request first, alone.
# In $L: bin/phone-PHONE, bin/server-SERVER (80 if not given), bin/netlab.
v=${1%+*}; s=80; [[ $1 == *+* ]] && s=${1#*+}; n=$2; shift 2
S='{"ways":{"firsts":[{"name":"TURN","packets":["<b 000300082112a442><r 12><b 0019000411000000>"]}]}}'
"$L/bin/netlab" -name "$n" -client "$L/bin/phone-$v" -server "$L/bin/server-$s" -kinds "${KIND:-quic-own}" -settings "$S" -net "mobile 432-35" -keep "$L/out/$n.log" "$@" 2>&1
