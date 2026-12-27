#!/bin/bash
# begins.sh A [B]: packets written for a network (core v0.98.0), by the programs bin/client-A and
# bin/server-A: a filter that lets a flow over UDP go on only where its first packet is X, for each
# kind of way; four beginnings of which the fourth is right, twice; a client that has learned that
# calls get through; what goes on each socket and port, and after a silence; and the first
# connection of a client that knows nothing, by turns with B, which has none of this.
#	begins.sh A B
A=$1 B=$2 N=${N:-50}
X='<b 0d0a0d0a><t><r 24>'
T='<b 0d0a0d0a><t><c><r 4>|<b 474554><rc 5-9><rd 3>|<n>'
W1='<b 0102><r 30>' W2='<b 474554202f><rc 20>' W3='<b 80><r 12>|<rd 8>' W4='<r 60>'
hand() { # NAME=PACKET|PACKET...: the user's own, as a client's settings
	python3 - "$@" <<'P'
import json,sys
print(json.dumps({"ways":{"firsts":[{"name":a.split('=',1)[0],"packets":a.split('=',1)[1].split('|')} for a in sys.argv[1:]]}}))
P
}
one() { # NAME BUILD FLAGS...
	local n=$1 b=$2; shift 2
	timeout 400 bin/netlab -client bin/client-$b -server bin/server-$b -name "$n" -keep logs/$n.log -keep-server logs/$n-srv.log "$@" 2>&1 | grep -v "measured by"
}
F=(-rule begins -begins "$X" -count 0 -h3-first stun,dns,whole)
own="quic-own hop-own h3-own web-h3-own"
for k in $own; do one through-$k $A -kinds $k "${F[@]}" -settings "$(hand x="$X")" -for 6s -wait 60s; done
for k in quic hop h3 h3-stun h3-dns web-h3 web-h3-stun web-h3-dns; do one others-$k $A -kinds $k "${F[@]}" -for 6s -wait 25s; done
for k in quic-own h3-own; do one wrong-$k $A -kinds $k "${F[@]}" -settings "$(hand w="$W1")" -for 6s -wait 25s; done
for i in 1 2 3; do for k in $own; do
	h=$PWD/homes/four-$k-$i; rm -rf $h; mkdir -p $h/client $h/server
	for t in first second; do
		one four-$k-$i-$t $A -kinds $k "${F[@]}" -settings "$(hand w1="$W1" w2="$W2" w3="$W3" x="$X")" -for 4s -wait 60s -home $h/client -server-dir $h/server | grep connected
		grep -o 'msg="[^"]*packets written for this network".*' logs/four-$k-$i-$t.log | cut -c5-120
	done
done; done
h=$PWD/homes/calls; rm -rf $h; mkdir -p $h/client $h/server cap
one calls-learned $A -kinds hop,hop-own -rule stun -count 16 -forget 15s -for 20s -wait 60s -home $h/client -server-dir $h/server
one calls-then $A -kinds hop,hop-own -rule begins -begins "$X" -count 0 -settings "$(hand x="$X")" -for 40s -wait 60s -home $h/client -server-dir $h/server -capture cap/calls.pcap
python3 "$(dirname "$0")/begins.py" cap/calls.pcap
for k in $own; do
	one wire-$k $A -kinds $k -settings "$(hand t="$T")" -idle -for 75s -wait 60s -capture cap/wire-$k.pcap
	python3 "$(dirname "$0")/begins.py" cap/wire-$k.pcap 0d0a0d0a all
done
[ -z "$B" ] && exit
four="$(hand w1="$W1" w2="$W2" w3="$W3" w4="$W4")"
for i in $(seq $N); do for net in open tcp; do
	D=(-way real -idle -for 1s -wait 60s); [ $net = tcp ] && D+=(-dark udp)
	one healthy-$net-none-$A $A "${D[@]}" | grep connected
	one healthy-$net-four-$A $A "${D[@]}" -settings "$four" | grep connected
	one healthy-$net-none-$B $B "${D[@]}" | grep connected
done; done
# What goes first on each way, and in what order, where only DNS gets anywhere.
for b in $A $B; do
	one order-$b $b -way real -dark cdn-tcp,cdn-udp,server -idle -for 1s -wait 70s -capture cap/order-$b.pcap
	python3 "$(dirname "$0")/firstseq.py" cap/order-$b.pcap
done
