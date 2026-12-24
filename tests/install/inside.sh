#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
#   tests/install/inside.sh SITE REPO PORT [package|user]...
#
# Runs inside a container: installs, checks, updates and removes AuRecon.
set -eu

export AURECON_SITE="$1" AURECON_REPO="$2"
port=$3
shift 3
[ $# -gt 0 ] || set -- package user

# shellcheck disable=SC1091 # an optional hook, e.g. for a proxy
[ -f /setup.sh ] && . /setup.sh
export DEBIAN_FRONTEND=noninteractive TERM=xterm-256color COLUMNS=110
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/try.XXXXXX")
export PATH="$HOME/.local/bin:$PATH"

if [ -n "${TERMUX_VERSION:-}" ]; then
    yes | pkg update > "$work/log" 2>&1 || tail "$work/log"
    yes | pkg install curl > "$work/log" 2>&1 || tail "$work/log"
elif command -v apk > /dev/null; then
    apk add --quiet curl python3
elif command -v apt-get > /dev/null; then
    apt-get update -qq
    apt-get install -y -qq curl ca-certificates > /dev/null 2>&1
fi

setup() {
    echo "== install.sh $*"
    curl -fsSL "$AURECON_SITE/install.sh" | sh -s -- "$@" > "$work/log" 2>&1 || { cat "$work/log"; exit 1; }
    grep '^Au' "$work/log"
}

if ! command -v python3 > /dev/null; then
    if curl -fsSL "$AURECON_SITE/install.sh" | sh -s -- --user > "$work/log" 2>&1 || ! grep 'Python 3.10 or newer is needed' "$work/log"; then
        cat "$work/log"
        exit 1
    fi
fi

for options; do
    [ "$options" = package ] && options='' || options=--user
    if [ -n "$options" ] && ! command -v python3 > /dev/null; then # it went with the package
        if command -v dnf > /dev/null; then dnf install -y -q python3; else zypper --quiet --non-interactive install python3; fi > "$work/log" 2>&1
    fi
    # shellcheck disable=SC2086 # empty means no argument
    setup $options
    (cd / && sh "$here/check.sh" "$port")
    # shellcheck disable=SC2086
    setup $options # an update
    aurecon --version
    if [ -z "$options" ]; then # package managers know the other spelling, too
        if [ -n "${TERMUX_VERSION:-}" ]; then other='pkg uninstall -y aurecon && pkg install -y AuRecon'
        elif dpkg -s aurecon; then other='apt-get remove -y aurecon && apt-get install -y AuRecon'
        elif pacman -Q aurecon; then other='pacman -R --noconfirm aurecon && pacman -S --noconfirm AuRecon'
        elif rpm -q aurecon; then other=$(command -v zypper || command -v dnf) && other="$other remove -y aurecon && $other install -y AuRecon"
        else other=''
        fi > /dev/null 2>&1
        if [ -n "$other" ]; then
            echo "== $other"
            sh -c "$other" > "$work/log" 2>&1 || { cat "$work/log"; exit 1; }
            hash -r
            aurecon --version
        fi
    fi
    # shellcheck disable=SC2086
    setup --uninstall $options
    hash -r # forget where the command was
    if command -v aurecon; then echo "still there"; exit 1; fi
done
