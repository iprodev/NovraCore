#!/bin/bash
# build.sh WORKTREE [NAME]: the measurement of WARP with the engine of that worktree
w=$1; n=${2:-$1}
cp /home/claude/lab/warp/zz_measure_test.go /home/claude/$w/internal/engine/
(cd /home/claude/$w && GOWORK=off go test -c -o /home/claude/bin/warp-$n.test ./internal/engine 2>&1 | head -8)
rm /home/claude/$w/internal/engine/zz_measure_test.go
