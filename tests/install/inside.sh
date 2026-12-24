#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
#   tests/install/inside.sh SITE REPO PORT [package|user|page]...
#
# Runs inside a container: installs, checks, updates and removes AuRecon, with
# install.sh (package), with install.sh --user (user) and by typing what the
# front page says (page), also for the unsigned copy of the site if there is one.
set -eu

export AURECON_SITE="$1" AURECON_REPO="$2"
port=$3
shift 3
[ $# -gt 0 ] || set -- package user page

# shellcheck disable=SC1091 # an optional hook, e.g. for a proxy
[ -f /setup.sh ] && . /setup.sh
export DEBIAN_FRONTEND=noninteractive TERM=xterm-256color COLUMNS=110
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/try.XXXXXX")
export PATH="$HOME/.local/bin:$PATH"
case ${PREFIX:-} in *com.termux*) termux=1 ;; *) termux='' ;; esac

if [ -n "$termux" ]; then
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

mkdir "$work/bin" # everything in here is done by root
printf '#!/bin/sh\nexec "$@"\n' > "$work/bin/sudo"
chmod 755 "$work/bin/sudo"

typed() { # SITE: does what its front page says for this system, and says yes to every question
    curl -fsSL "$1/" > "$work/page"
    if [ -n "$termux" ]; then system=termux
    elif command -v apt-get > /dev/null; then system=debian
    elif command -v pacman > /dev/null; then system=arch
    elif command -v dnf > /dev/null; then system=fedora
    elif command -v zypper > /dev/null; then system=opensuse
    else return 0
    fi
    if [ $system = opensuse ]; then # zypper takes a yes only from a terminal
        sed -n 's/.*openSUSE: <code>\(.*\)<\/code>.*/\1/p' "$work/page" | sed 's/sudo zypper/& --non-interactive --gpg-auto-import-keys/g'
    else sed -n "/<details id=\"$system\">/,/<\/pre>/p" "$work/page" | sed '1d; s/.*<pre>//; s/<\/pre>.*//'
    fi | sed 's/&gt;/>/g; s/&lt;/</g; s/&amp;/\&/g' > "$work/commands"
    grep -q 'install aurecon\|-Syu aurecon' "$work/commands" || { echo "nothing for $system on $1/"; exit 1; }
    if [ $system = arch ]; then # an image can be older than any system in use
        pacman-key --init
        for keys in archlinux-keyring manjaro-keyring; do pacman -Sy --noconfirm --needed $keys || true; done
    fi > /dev/null 2>&1
    sed 's/^/== $ /' "$work/commands"
    yes 2> /dev/null | PATH="$work/bin:$PATH" sh -e "$work/commands" > "$work/log" 2>&1 || { cat "$work/log"; exit 1; }
    hash -r
    aurecon --version
    remove
}

remove() { # [--user]
    setup --uninstall "$@"
    hash -r # forget where the command was
    if command -v aurecon; then echo "still there"; exit 1; fi
}

if ! command -v python3 > /dev/null; then
    if curl -fsSL "$AURECON_SITE/install.sh" | sh -s -- --user > "$work/log" 2>&1 || ! grep 'Python 3.10 or newer is needed' "$work/log"; then
        cat "$work/log"
        exit 1
    fi
fi

for options; do
    case $options in
    page)
        typed "$AURECON_SITE"
        if curl -fsSL -o /dev/null "$AURECON_SITE/unsigned/" 2> /dev/null; then
            typed "$AURECON_SITE/unsigned"
            (
                AURECON_SITE=$AURECON_SITE/unsigned
                setup
                aurecon --version
                remove
            )
        fi
        continue
        ;;
    package) options='' ;;
    *) options=--user ;;
    esac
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
        if [ -n "$termux" ]; then other='pkg uninstall -y aurecon && pkg install -y AuRecon'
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
    remove $options
done
