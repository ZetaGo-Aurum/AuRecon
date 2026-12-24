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
# With $SITE and $REPO it takes the published ones from there instead.
# DOCKER_ARGS goes to docker.
set -eu

[ $# -gt 0 ] || { sed -n '4,12s/^# \{0,1\}//p' "$0"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
server=
trap '[ -z "$server" ] || kill $server; rm -rf "$work"' EXIT
if [ -z "${SITE:-}" ]; then
    SITE=http://127.0.0.1:8099 REPO=http://127.0.0.1:8099/repo
    "$here/serve.sh" "${PUBLIC:-$root/public}" "${DIST:-$root/dist}" 8099 "$work" &
    server=$!
    until curl -fs --noproxy '*' -o /dev/null $SITE/; do
        kill -0 $server 2> /dev/null || { cat "$work/log"; exit 1; }
        sleep 0.2
    done
fi

try() { # IMAGE PORT
    # shellcheck disable=SC2086 # several arguments on purpose
    docker run --rm --network host -v "$here:/tests:ro" ${DOCKER_ARGS:-} \
        "$1" sh /tests/inside.sh "$SITE" "$REPO" "$2" > "$work/$2" 2>&1
}

port=8100
for image; do
    port=$((port + 2))
    try "$image" $port &
    echo "$! $port $image" >> "$work/jobs"
done

bad=0
while read -r job port image; do
    if ! wait "$job"; then # the servers of a system can have a bad moment, so there is a second try
        echo "once more: $image"
        sed 's/^/     /' "$work/$port"
        sleep 20
        try "$image" "$port" < /dev/null || {
            bad=1
            echo "BAD  $image"
            sed 's/^/     /' "$work/$port"
            continue
        }
    fi
    echo "ok   $image"
    sed -n 's/^== /     /p' "$work/$port"
done < "$work/jobs"
exit $bad
