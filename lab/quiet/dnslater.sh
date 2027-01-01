#!/bin/bash
# dnslater.sh VERSION WHEN: the session is on DNS, and SSH is open only from WHEN on
v=$1; w=$2; n=later-$w
cd /home/claude/relay/q
rm -rf run-$v-$n; cp -r b2-$v run-$v-$n
../netlab-quiet3 -name "$v: SSH opens at $w" -client ../bin/phone-$v -server ../bin/server-107 -way real-true-dns -home $PWD/run-$v-$n/home -server-dir $PWD/run-$v-$n/server -net "mobile 432-35" -keep $v-$n.log -alone dns -alone-then dns+ssh@$w -rtt 290ms -events -for 1500s 2>&1 | grep -E "connected \(|connected at" | cut -c1-300
