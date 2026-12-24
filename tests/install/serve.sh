#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
#   tests/install/serve.sh PUBLIC DIST PORT WORK
#
# Stands in for GitHub: the pages at /, the newest release under /repo.
set -eu

mkdir -p "$4/site"
cp -R "$1/." "$4/site/"
mkdir -p "$4/site/repo/releases/latest"
cp -R "$2" "$4/site/repo/releases/latest/download"
exec python3 -m http.server --bind 127.0.0.1 --directory "$4/site" "$3" > "$4/log" 2>&1
