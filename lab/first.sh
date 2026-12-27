#!/bin/bash
# first.sh NAME RUNS CLIENT:SERVER[,CLIENT:SERVER...] FLAGS...: how soon a client that knows nothing yet is connected, over what, and
# where the session goes from there. A line for each run; P at a time (3). TIMES=2 has each connect so often, with what it learned.
name=$1 runs=$2 vs=${3//,/ }; shift 3
cd "${LAB:-.}"
n=${NETLAB:-netlab-spare} times=${TIMES:-1}
one() { # run, client:server, flags
	r=$1 c=${2%%:*} s=${2##*:}; shift 2
	h=$(mktemp -d); mkdir -p $h/client $h/server
	for t in $(seq $times); do
		l=logs/fi-$name-$c-$r-$t
		rm -f $l.log $l.server; timeout 900 bin/$n -client bin/$c -server bin/$s -events -wait ${WAIT:-150s} -name "$name $c $r" -home $h/client -server-dir $h/server -keep $l.log -keep-server $l.server "$@" > $l.txt 2>&1
	done
	rm -rf $h
}
export -f one; export name n times WAIT
for r in $(seq $runs); do for v in $vs; do printf '%s\0' "$r $v"; done; done | xargs -0 -P ${P:-3} -I{} bash -c 'set -- {} "$@"; one "$@"' _ "$@"
for v in $vs; do c=${v%%:*}; for t in $(seq $times); do for r in $(seq $runs); do python3 src/lab/first.py "$name" $c $r $t logs/fi-$name-$c-$r-$t; done; done; done
