#!/bin/bash
# as.sh KIND LEARNED SCRIPT ...: that script, of a way of that kind (hop-own has 101 ports, quic-own one), by a phone
# that has learned LEARNED (SECONDS,PACKETS, for prep.py)
cd "$(dirname "$0")"; export KIND=$1 LEARNED=${2/,/ }; [[ "$*" == *kept* ]] && export KEPT=1; shift 2; exec "./$@"
