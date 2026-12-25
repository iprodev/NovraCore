#!/bin/bash
# itself.sh NAME RUNS CLIENT:SERVER[,CLIENT:SERVER...] FLAGS...: a way over DNS alone, by turns, client by client.
name=$1; runs=$2; vs=${3//,/ }; shift 3
cd "${LAB:-/home/claude/lab}"
for r in $(seq $runs); do for v in $vs; do
	c=${v%%:*} s=${v##*:}
	direct=(-direct true); [[ $s == *087* || $s == *086* || $s == *085* ]] && direct=()
	timeout 900 bin/netlab-dns -client bin/$c -server bin/$s -kinds true-dns "${direct[@]}" -name "$name $c" -keep "logs/$name-$c-$r.log" -keep-server "logs/$name-$c-$r-server.log" -results "res-$name.jsonl" "$@" 2>&1
done; done
