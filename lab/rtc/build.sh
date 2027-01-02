#!/bin/bash
# build.sh NAME CORE: the program of this directory with the core of the tree CORE, as ./bin/rtclab-NAME
set -e
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p bin "$2/internal/e2e/zzrtc"
cp "$here/main.go.txt" "$2/internal/e2e/zzrtc/main.go"
trap 'rm -rf "$2/internal/e2e/zzrtc"' EXIT
(cd "$2" && go build -o "$OLDPWD/bin/rtclab-$1" ./internal/e2e/zzrtc)
