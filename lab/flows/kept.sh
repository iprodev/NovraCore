#!/bin/bash
# kept.sh: slow.sh, of a phone that stays the same
cd "$(dirname "$0")"; KEEP=kept exec ./slow.sh "$@"
