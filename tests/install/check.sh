#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
#   tests/install/check.sh [PORT]
#
# Is the installed `aurecon` complete? It meets nothing but its own practice
# site on this machine. ENGINE=none expects the stand-in in Python.
set -eu

port=${1:-8765}
work=$(mktemp -d "${TMPDIR:-/tmp}/check.XXXXXX")
export AURECON_HOME="$work/home" AURECON_TOKEN=a-token-for-the-check PYTHONUTF8=1
site='' web=''
trap 'kill $site $web 2> /dev/null || true; rm -rf "$work"' EXIT

fail() {
    echo "BAD  $1"
    shift
    [ $# = 0 ] || tail -n 30 "$@"
    exit 1
}
run() { # name, words the answer has to have, command...
    name=$1 words=$2
    shift 2
    "$@" > "$work/out" 2> "$work/err" || fail "$name: exit $?" "$work/out" "$work/err"
    grep -q -- "$words" "$work/out" || fail "$name: no '$words'" "$work/out" "$work/err"
    echo "ok   $name"
}

run version '^AuRecon [0-9]' aurecon --version
aurecon doctor > "$work/doctor" || fail doctor "$work/doctor"
case ${ENGINE:-native} in
none) ;;
*) grep -q 'Native engine *[0-9]' "$work/doctor" || fail 'native engine' "$work/doctor" ;;
esac
echo "ok   doctor: $(grep 'Native engine' "$work/doctor" | tr -s ' ')"
run phone Telkomsel aurecon phone +6281234567890 -p passive
run laws 'Pasal 332' aurecon laws indonesia --details
run languages 日本 aurecon --lang ja laws japan
run guide AuRecon aurecon guide start

aurecon demo --port "$port" > "$work/site" 2>&1 &
site=$!
aurecon serve --port $((port + 1)) --no-open > "$work/web" 2>&1 &
web=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    curl -fs --noproxy '*' -o "$work/page" "http://127.0.0.1:$port/" && break
    sleep 1
done
aurecon scan "http://127.0.0.1:$port" -y -q -p quick --print url > "$work/urls" 2> "$work/err" || fail scan "$work/err"
found=$(wc -l < "$work/urls")
[ "$found" -ge 10 ] || fail "scan: only $found addresses" "$work/urls" "$work/err"
echo "ok   scan: $((found)) addresses"
run ports ":$port" aurecon ports 127.0.0.1 -y -q --ports "$port" --print port
aurecon report -o "$work/report.html" > "$work/out" 2>&1 || fail report "$work/out"
grep -q '</html>' "$work/report.html" || fail 'report is cut off' "$work/out"
echo "ok   report: $(($(wc -c < "$work/report.html") / 1024)) KB"
curl -fs --noproxy '*' -H "Authorization: Bearer $AURECON_TOKEN" "http://127.0.0.1:$((port + 1))/api/state" > "$work/out" || fail 'web interface' "$work/web"
echo "ok   web interface"
