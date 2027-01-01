#!/bin/bash
cd /home/claude/relay/q; rm -f ten-*.out
for k in 1 2 3 4 5 6 7 8 9 10; do for v in new 107; do ../known18.sh $v ten-$k -for 18s 2>&1 | grep -E "moved|not connected|connected at" >> ten-$v.out; done; done
