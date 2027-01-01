#!/bin/bash
for a in stun ssh cdn dns; do /home/claude/relay/quiet-run.sh 107 open-$a -silent 90s -alone $a -wait 640s -for 5s > /home/claude/relay/q/107-open-$a.out 2>&1; done
