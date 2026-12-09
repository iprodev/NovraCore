#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Fails if a module linked into Novra's binaries has no licence file or is
# under a GPL-family licence. Novra itself is AGPL-3.0, but it only takes
# permissively licensed dependencies (docs/ARCHITECTURE.md, section 16.4).
set -eu

status=0
for dir in $(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Dir}}{{end}}{{end}}' ./... | sort -u); do
	licence=$(find "$dir" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' \) | head -n 1)
	if [ -z "$licence" ]; then
		echo "no licence file: $dir"
		status=1
	elif grep -qiE 'GNU (LESSER |AFFERO |LIBRARY )?GENERAL PUBLIC LICENSE' "$licence"; then
		echo "GPL-family licence: $dir"
		status=1
	fi
done
exit "$status"
