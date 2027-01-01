#!/bin/bash
# build-phone.sh NAME CORE: the lab's phone on the core in a folder
cd /home/claude/lab/src/lab/phone
{ cat go.mod; echo; echo "replace github.com/iprodev/novracore => $2"; } > /tmp/phone-$1.mod; cp $2/go.sum /tmp/phone-$1.sum
GOWORK=off GOFLAGS=-mod=mod go build -modfile=/tmp/phone-$1.mod -o /home/claude/relay/bin/phone-$1.tmp . && mv /home/claude/relay/bin/phone-$1.tmp /home/claude/relay/bin/phone-$1
