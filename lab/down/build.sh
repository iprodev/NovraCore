#!/bin/bash
# build.sh NAME CORE SERVER: both ends, from the trees of the core and the server given in full, as client-NAME and server-NAME in ./bin
set -e
S=$3 D=$PWD; W=$D/work/$1.work
mkdir -p bin work
printf 'go 1.26.2\n\nuse (\n\t%s\n\t%s\n)\n' "$2" "$S" > $W
export GOWORK=$W CGO_ENABLED=0
(cd $2 && go build -trimpath -o $D/bin/client-$1 ./cmd/novra) && (cd $S && go build -trimpath -o $D/bin/server-$1 ./cmd/novra-server)
ls -la bin/*-$1 | awk '{print $5,$9}'
