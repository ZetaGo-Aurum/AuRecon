#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
# Installs AuRecon in fresh containers, the way the front page says:
#
#   python packaging/build.py deb termux pacman rpm portable windows
#   python packaging/build.py repos --site http://127.0.0.1:8099
#   tests/install/run.sh debian:12 archlinux fedora alpine termux/termux-docker:x86_64
#
# Serves public/ and dist/ (or $PUBLIC and $DIST) on port 8099 for that time.
# DOCKER_ARGS goes to docker.
set -eu

[ $# -gt 0 ] || { sed -n '4,11s/^# \{0,1\}//p' "$0"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
"$here/serve.sh" "${PUBLIC:-$root/public}" "${DIST:-$root/dist}" 8099 "$work" &
server=$!
trap 'kill $server; rm -rf "$work"' EXIT
until curl -fs --noproxy '*' -o /dev/null http://127.0.0.1:8099/; do
    kill -0 $server 2> /dev/null || { cat "$work/log"; exit 1; }
    sleep 0.2
done

port=8100
for image; do
    port=$((port + 2))
    # shellcheck disable=SC2086 # several arguments on purpose
    docker run --rm --network host -v "$here:/tests:ro" ${DOCKER_ARGS:-} \
        "$image" sh /tests/inside.sh http://127.0.0.1:8099 http://127.0.0.1:8099/repo "$port" > "$work/$port" 2>&1 &
    echo "$! $port $image" >> "$work/jobs"
done

bad=0
while read -r job port image; do
    if wait "$job"; then
        echo "ok   $image"
        sed -n 's/^== /     /p' "$work/$port"
    else
        bad=1
        echo "BAD  $image"
        sed 's/^/     /' "$work/$port"
    fi
done < "$work/jobs"
exit $bad
