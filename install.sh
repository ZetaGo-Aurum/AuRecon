#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
# AuRecon installer for Linux, macOS, Android (Termux) and other Unix systems.
#
#   curl -fsSL https://zetago-aurum.github.io/AuRecon/install.sh | sh
#   wget -qO- https://zetago-aurum.github.io/AuRecon/install.sh | sh
#
# With options:  curl -fsSL ... | sh -s -- --user
#
#   --user       only for you, in ~/.local, without root
#   --source     build from the source code instead of a finished package
#   --uninstall  remove AuRecon again; settings and history stay
#   --help       show this text
#
# AURECON_LANG=id in the environment gives these messages in Indonesian.
#
# Debian, Ubuntu, Kali, Arch, Manjaro, Fedora, openSUSE and Termux get a package
# and its repository, so later updates come with the system's own. Any other
# system gets a folder, and a Python for it where there is none from 3.10 on. It
# works on a system set up a minute ago, and asks for nothing but your password.
set -eu

site=${AURECON_SITE:-https://zetago-aurum.github.io/AuRecon}
home=${AURECON_REPO:-https://github.com/ZetaGo-Aurum/AuRecon}
pythons=https://github.com/astral-sh/python-build-standalone/releases/download
work=
sudo=

case ${AURECON_LANG:-} in
id*) id=1 ;;
*) id= ;;
esac
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    gold=$(printf '\033[38;5;220m') red=$(printf '\033[31m') plain=$(printf '\033[0m')
else
    gold='' red='' plain=''
fi

say() { # English, Indonesian
    if [ -n "$id" ]; then echo "${gold}Au${plain} $2"; else echo "${gold}Au${plain} $1"; fi
}
die() {
    if [ -n "$id" ]; then echo "${red}x${plain} $2" >&2; else echo "${red}x${plain} $1" >&2; fi
    exit 1
}
has() { command -v "$1" > /dev/null 2>&1; }

fetch() { # URL, file; fails quietly
    if has curl; then
        curl -fsSL --retry 2 --connect-timeout 20 -o "$2" "$1" 2> /dev/null
    elif has wget; then
        wget -q -T 20 -O "$2" "$1" 2> /dev/null
    else
        die "curl or wget is needed." "Butuh curl atau wget."
    fi
}

begin() {
    work=$(mktemp -d "${TMPDIR:-/tmp}/aurecon.XXXXXX")
    trap 'rm -rf "$work"' EXIT
    trap 'exit 130' INT TERM
}

root() { # sets $sudo, or stops
    [ "$(id -u)" = 0 ] && return
    for sudo in sudo doas; do
        has $sudo && return
    done
    sudo=
    die "This needs root. Run it as root, or add --user to install only for you." \
        "Ini butuh root. Jalankan sebagai root, atau tambahkan --user untuk memasang hanya bagi Anda."
}

sha256() {
    if has sha256sum; then sha256sum "$1"; elif has shasum; then shasum -a 256 "$1"; else openssl dgst -sha256 -r "$1"; fi | cut -d ' ' -f 1
}

# ---- repositories -----------------------------------------------------------

# Reads what the site offers. Sets $version, and $signed when the site is signed.
offer() {
    fetch "$site/version.txt" "$work/version" || return 1
    version=$(sed -n 1p "$work/version")
    signed=
    [ "$(sed -n 2p "$work/version")" = signed ] && signed=1
    [ -n "$version" ]
}

key() { # file name: fetches the key of a signed site
    [ -n "$signed" ] || {
        say "The repository has no signature yet, only HTTPS protects it." "Repositori belum bertanda tangan, hanya dilindungi HTTPS."
        return 1
    }
    fetch "$site/$1" "$work/$1" || die "The key of the repository is missing: $site/$1" "Kunci repositori tidak ada: $site/$1"
}

# For apt: a setting that you have changed stays as it is, without a question.
unasked='-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold'

with_apt() { # folder of the repository, prefix of the system
    etc=$2/etc/apt
    if key aurecon.gpg; then
        $sudo mkdir -p "$etc/keyrings"
        $sudo cp "$work/aurecon.gpg" "$etc/keyrings/aurecon.gpg"
        $sudo chmod 644 "$etc/keyrings/aurecon.gpg"
        trust="signed-by=$etc/keyrings/aurecon.gpg" list=stable
    else
        trust="trusted=yes" list=unsigned
    fi
    echo "deb [$trust] $site/$1 $list main" > "$work/list"
    $sudo mkdir -p "$etc/sources.list.d"
    $sudo cp "$work/list" "$etc/sources.list.d/aurecon.list"
    $sudo chmod 644 "$etc/sources.list.d/aurecon.list"
}

waited=
busy() { # waits a moment, for 5 minutes in all: a new system is often busy with its updates
    [ -n "$waited" ] || say "The system is busy with updates; waiting for it." "Sistem sedang sibuk dengan pembaruan; menunggu sampai selesai."
    waited=$waited.
    sleep 3
    [ ${#waited} -lt 100 ]
}

lists() { # reads the lists of apt until our package is in them
    for try in 1 2 3; do
        # What other sources have to say does not matter here, but the lock does.
        while ! $sudo env LC_ALL=C apt-get update -qq "$@" 2> "$work/error" && grep -q 'get lock' "$work/error" && busy; do :; done
        if apt-cache policy aurecon | grep -qF " $site/"; then return 0; fi
        [ $try = 3 ] || sleep 3
    done
    cat "$work/error" >&2
    return 1
}

fits_apt() { $sudo env LC_ALL=C apt-get install --dry-run aurecon > "$work/plan" 2>&1; }

debian() {
    root
    with_apt apt ''
    # Only this list is new; when the others are there, they need no refresh.
    set -- -o Dir::Etc::sourcelist=sources.list.d/aurecon.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 -o Acquire::Retries=0
    ls /var/lib/apt/lists/*_Packages* > /dev/null 2>&1 || set --
    if ! lists "$@"; then
        say "apt gets no package from $site; trying without it." "apt tidak mendapat paket dari $site; mencoba tanpa paket."
    elif ! fits_apt && ! { lists && fits_apt; }; then
        grep '^ aurecon : \|^E: ' "$work/plan" || true
        say "The package does not fit this system; trying without it." "Paketnya tidak cocok untuk sistem ini; mencoba tanpa paket."
    else
        # shellcheck disable=SC2086 # several options on purpose
        set -- $sudo env DEBIAN_FRONTEND=noninteractive apt-get install $unasked -o DPkg::Lock::Timeout=600 aurecon
        "$@" || { lists && "$@"; } # old lists name packages that are gone
        return
    fi
    $sudo rm -f /etc/apt/sources.list.d/aurecon.list /etc/apt/keyrings/aurecon.gpg
    folder
}

termux() {
    with_apt termux "$PREFIX"
    lists || true # by itself, pkg does not notice a new list
    # Python recommends a compiler and a window toolkit there: 120 MB that nobody needs for this.
    # shellcheck disable=SC2086 # several options on purpose
    set -- install $unasked --no-install-recommends aurecon
    pkg "$@" || pkg --check-mirror "$@" # the second one takes another server
    if ! starts; then
        say "Some libraries here are too old for it; bringing Termux up to date." "Sebagian pustaka di sini terlalu lama; Termux diperbarui dulu."
        # shellcheck disable=SC2086
        pkg upgrade $unasked
        starts || aurecon --version
    fi
}

starts() {
    python3 -c 'import ssl, sqlite3, zlib' > /dev/null 2>&1 && aurecon --version > /dev/null 2>&1
}

pacman_conf() { # takes our part out of the settings and adds what comes in instead
    awk '/^\[/ { ours = ($0 == "[aurecon]") } ours { next } /^$/ { blank = blank "\n"; next } { printf "%s%s\n", blank, $0; blank = "" }' \
        /etc/pacman.conf > "$work/conf"
    cat >> "$work/conf"
    $sudo cp "$work/conf" /etc/pacman.conf
}

arch() {
    root
    level=Never # should the repository be signed one day, pacman would stop at a key it does not know
    if key aurecon.asc; then
        $sudo pacman-key --init > /dev/null 2>&1 || true
        $sudo pacman-key --add "$work/aurecon.asc"
        print=$(gpg --show-keys --with-colons "$work/aurecon.asc" | awk -F: '/^fpr/ { print $10; exit }')
        $sudo pacman-key --lsign-key "$print"
        level='Required DatabaseOptional'
    fi
    # shellcheck disable=SC2016 # pacman fills in $arch
    printf '\n[aurecon]\nSigLevel = %s\nServer = %s/arch/$arch\n' "$level" "$site" | pacman_conf
    # Without Python the whole system is brought up to date with it: Arch does not
    # support installing new libraries into an old system.
    if has python3; then sync=-Sy; else sync=-Syu; fi
    set -- $sudo pacman $sync --noconfirm --needed aurecon
    while [ -e /var/lib/pacman/db.lck ] && busy; do :; done
    "$@" || { sleep 5 && "$@"; } # a server may have a bad moment
}

fedora() {
    root
    fetch "$site/rpm/aurecon.repo" "$work/repo" || die "Not found: $site/rpm/aurecon.repo" "Tidak ada: $site/rpm/aurecon.repo"
    if has zypper; then
        $sudo cp "$work/repo" /etc/zypp/repos.d/aurecon.repo
        $sudo env ZYPP_LOCK_TIMEOUT=600 zypper --non-interactive --gpg-auto-import-keys install aurecon
    else
        $sudo cp "$work/repo" /etc/yum.repos.d/aurecon.repo
        $sudo dnf install -y aurecon || {
            $sudo rm -f /etc/yum.repos.d/aurecon.repo
            say "The package does not fit this system; trying without it." "Paketnya tidak cocok untuk sistem ini; mencoba tanpa paket."
            $sudo dnf install -y python3.12 || true # RHEL 8 and 9 have it beside their own
            folder
        }
    fi
}

alpine() { # has no package yet, but the Python for the folder
    root
    has python3 || $sudo apk add --quiet python3
    folder
}

# ---- a folder of its own ----------------------------------------------------

find_python() { # sets $py to a Python that is new enough
    for py in "${AURECON_PYTHON:-python3}" python3.15 python3.14 python3.13 python3.12 python3.11 python3.10 python "$app-python/bin/python3"; do
        # On a new Mac this one only opens a window that offers developer tools.
        case $(uname -s)$(command -v "$py") in Darwin/usr/bin/python3) continue ;; esac
        has "$py" && fits "$py" && return
    done
    own_python ||
        die "Python 3.10 or newer is needed. Install it with your system's package manager, then run this again." \
            "Butuh Python 3.10 atau lebih baru. Pasang lewat manajer paket sistem Anda, lalu jalankan lagi."
}

fits() {
    "$1" -c 'import sys, ssl, sqlite3; sys.exit(sys.version_info < (3, 10))' 2> /dev/null
}

own_python() { # one for AuRecon alone, next to it
    case $(uname -s)-$(uname -m) in
    Darwin-arm64) build=aarch64-apple-darwin sum=31560ea435133f1f81691492e56a84471e618ce242a835eb87e24c79c57c993c ;;
    Darwin-x86_64) build=x86_64-apple-darwin sum=9e108fdb39f20ebcd1e618c3ece8d34e9b98731429e5f81729c867e94604b191 ;;
    Linux-aarch64) build=aarch64-unknown-linux-gnu sum=0d5e1d3b73331d78d11d2d8653f20fb6efb1ac2fac62845cd7fdd87dc2da2758 ;;
    Linux-x86_64) build=x86_64-unknown-linux-gnu sum=af8720bd1e0d71d84f3da6cbf0d8ac93fc1bc381e868f173c880a3f134bd0b19 ;;
    *) return 1 ;;
    esac
    say "No Python from 3.10 on here; fetching one for AuRecon alone." "Tidak ada Python 3.10 ke atas di sini; mengunduh satu khusus untuk AuRecon."
    fetch "$pythons/20261215/cpython-3.14.11%2B20261215-$build-install_only_stripped.tar.gz" "$work/python.tar.gz" || return 1
    [ "$(sha256 "$work/python.tar.gz")" = $sum ] || return 1
    rm -rf "$app-python"
    mkdir -p "$app-python"
    tar -xzf "$work/python.tar.gz" -C "$app-python" --strip-components=1
    py=$app-python/bin/python3
    fits "$py" || { rm -rf "$app-python"; return 1; }
}

machine() { # name of the finished folder for this machine
    case $(uname -s) in
    Darwin) echo macos-universal ;;
    Linux)
        case $(uname -m) in
        x86_64|amd64) echo linux-x86_64 ;;
        aarch64|arm64) echo linux-aarch64 ;;
        armv6*|armv7*|armv8l) echo linux-armv6l ;;
        i?86) echo linux-i686 ;;
        riscv64) echo linux-riscv64 ;;
        *) echo any ;;
        esac
        ;;
    *) echo any ;;
    esac
}

places() { # sets $app and $bin
    if [ "$(id -u)" = 0 ] && [ -z "$only_me" ]; then
        app=/opt/aurecon bin=/usr/local/bin
    else
        app=$HOME/.local/lib/aurecon bin=$HOME/.local/bin
    fi
}

folder() { # the finished folder from the newest release, or built here
    places
    find_python
    if [ -z "$from_source" ] && fetch "$home/releases/latest/download/SHA256SUMS" "$work/sums"; then
        name=$(sed -n "s/^[0-9a-f]*  \(aurecon-.*-$(machine)\.tar\.gz\)$/\1/p" "$work/sums")
        [ -n "$name" ] || die "The newest release has nothing for $(machine)." "Rilis terbaru tidak punya paket untuk $(machine)."
        say "Fetching $name" "Mengunduh $name"
        fetch "$home/releases/latest/download/$name" "$work/$name" || die "Download failed." "Unduhan gagal."
        [ "$(sha256 "$work/$name")" = "$(sed -n "s/^\([0-9a-f]*\)  $name$/\1/p" "$work/sums")" ] ||
            die "$name is damaged: its checksum is wrong." "$name rusak: checksum tidak cocok."
        mkdir "$work/new"
        tar -xzf "$work/$name" -C "$work/new" --strip-components=1
    else
        build
    fi
    put
}

build() { # makes $work/new from source
    here=$(cd "$(dirname "$0")" 2> /dev/null && pwd || echo /nowhere)
    if [ -f "$here/packaging/build.py" ]; then
        code=$here
    else
        say "Fetching the source code" "Mengunduh kode sumber"
        fetch "$home/archive/refs/heads/main.tar.gz" "$work/source.tar.gz" || die "Cannot fetch $home" "Tidak bisa mengunduh $home"
        mkdir "$work/source"
        tar -xzf "$work/source.tar.gz" -C "$work/source" --strip-components=1
        code=$work/source
    fi
    if ! has uv && ! "$py" -m pip --version > /dev/null 2>&1; then
        die "Building needs pip or uv: install python3-pip, then run this again." "Untuk membangun butuh pip atau uv: pasang python3-pip, lalu jalankan lagi."
    fi
    mkdir -p "$work/engines"
    if has cargo; then
        say "Building the native engine (a minute or two)" "Membangun mesin native (satu dua menit)"
        if (cd "$code/engine" && CARGO_TARGET_DIR="$work/target" cargo build --release --locked --quiet); then
            mkdir "$work/engines/here"
            cp "$work/target/release/aurecon-engine" "$work/engines/here/"
        else
            say "That did not work; the slower stand-in in Python takes over." "Tidak berhasil; pengganti dalam Python yang lebih lambat dipakai."
        fi
    else
        say "No Rust compiler here, so the slower stand-in in Python is used." "Tidak ada kompiler Rust, jadi dipakai pengganti dalam Python yang lebih lambat."
    fi
    machine=
    [ -d "$work/engines/here" ] && machine=here
    "$py" "$code/packaging/build.py" folder --dist "$work" --engines "$work/engines" --machine "$machine"
    mv "$work/folder" "$work/new"
}

put() { # moves the new folder in place of the old one
    mkdir -p "$(dirname "$app")" "$bin"
    rm -rf "$app.new"
    cp -R "$work/new" "$app.new"
    sed "1s|.*|#!$(command -v "$py")|" "$app.new/bin/aurecon" > "$work/start"
    cat "$work/start" > "$app.new/bin/aurecon"
    rm -rf "$app"
    mv "$app.new" "$app"
    ln -sf "$app/bin/aurecon" "$bin/aurecon"
    # On a system that tells big letters from small ones, both names work.
    [ -e "$bin/AuRecon" ] || ln -s "$app/bin/aurecon" "$bin/AuRecon"
    for shell in bash-completion/completions/aurecon zsh/site-functions/_aurecon fish/vendor_completions.d/aurecon.fish man/man1/aurecon.1.gz; do
        share=$(dirname "$bin")/share/$shell
        [ -f "$app/share/$shell" ] && mkdir -p "$(dirname "$share")" && ln -sf "$app/share/$shell" "$share"
    done
    case :$PATH: in
    *:"$bin":*) ;;
    *) path ;;
    esac
}

path() { # adds $bin to the PATH of new shells
    case ${SHELL:-} in
    */zsh) profile=$HOME/.zshrc ;;
    */bash) profile=$HOME/.bashrc ;;
    */fish)
        mkdir -p "$HOME/.config/fish/conf.d"
        echo "fish_add_path $bin # AuRecon" > "$HOME/.config/fish/conf.d/aurecon.fish"
        profile=
        ;;
    *) profile=$HOME/.profile ;;
    esac
    if [ -n "$profile" ] && ! grep -qs '# AuRecon$' "$profile"; then
        # shellcheck disable=SC2016 # the shell that reads it fills in $PATH
        printf '\nexport PATH="%s:$PATH" # AuRecon\n' "$bin" >> "$profile"
    fi
    say "Open a new terminal, so it finds the command." "Buka terminal baru supaya perintahnya ditemukan."
}

# ---- removing ---------------------------------------------------------------

uninstall() {
    gone=
    if [ -n "${PREFIX:-}" ] && [ -f "$PREFIX/etc/apt/sources.list.d/aurecon.list" ]; then
        pkg uninstall -y aurecon
        rm -f "$PREFIX/etc/apt/sources.list.d/aurecon.list" "$PREFIX/etc/apt/keyrings/aurecon.gpg"
        gone=1
    elif has dpkg && dpkg -s aurecon > /dev/null 2>&1; then
        root
        $sudo apt-get remove -y aurecon
        $sudo rm -f /etc/apt/sources.list.d/aurecon.list /etc/apt/keyrings/aurecon.gpg
        gone=1
    elif has pacman && pacman -Q aurecon > /dev/null 2>&1; then
        root
        $sudo pacman -R --noconfirm aurecon
        pacman_conf < /dev/null
        $sudo rm -f /var/lib/pacman/sync/aurecon.*
        gone=1
    elif has rpm && rpm -q aurecon > /dev/null 2>&1; then
        root
        $sudo "$(has zypper && echo zypper || echo dnf)" remove -y aurecon
        $sudo rm -f /etc/yum.repos.d/aurecon.repo /etc/zypp/repos.d/aurecon.repo
        gone=1
    fi
    places
    if [ -d "$app" ]; then
        rm -rf "$app" "$app-python"
        for link in "$bin/aurecon" "$bin/AuRecon" "$(dirname "$bin")"/share/bash-completion/completions/aurecon "$(dirname "$bin")"/share/zsh/site-functions/_aurecon \
            "$(dirname "$bin")"/share/fish/vendor_completions.d/aurecon.fish "$(dirname "$bin")"/share/man/man1/aurecon.1.gz; do
            [ -L "$link" ] && [ ! -e "$link" ] && rm "$link"
        done
        rm -f "$HOME/.config/fish/conf.d/aurecon.fish"
        for profile in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
            if grep -qs '# AuRecon$' "$profile"; then
                sed '/# AuRecon$/d' "$profile" > "$work/profile"
                cat "$work/profile" > "$profile"
            fi
        done
        gone=1
    fi
    [ -n "$gone" ] || die "AuRecon is not installed." "AuRecon tidak terpasang."
    say "Removed. Settings and history are still in ~/.config/aurecon and ~/.local/share/aurecon." \
        "Terhapus. Pengaturan dan riwayat masih ada di ~/.config/aurecon dan ~/.local/share/aurecon."
}

# ---- which way --------------------------------------------------------------

main() {
    only_me='' from_source='' remove=''
    for arg; do
        case $arg in
        --user) only_me=1 ;;
        --source) from_source=1 ;;
        --uninstall) remove=1 ;;
        -h|--help)
            sed -n '4,21s/^# \{0,1\}//p' "$0"
            return
            ;;
        *) die "Unknown option: $arg (try --help)" "Opsi tidak dikenal: $arg (coba --help)" ;;
        esac
    done
    begin
    if [ -n "$remove" ]; then
        uninstall
        return
    fi
    way=folder
    if [ -n "$only_me$from_source" ]; then :
    elif ! offer; then
        say "No answer from $site; trying without a package." "Tidak ada jawaban dari $site; mencoba tanpa paket."
    else
        if [ -n "${TERMUX_VERSION:-}" ] || case ${PREFIX:-} in *com.termux*) true ;; *) false ;; esac then
            way=termux
        elif has apt-get && has dpkg; then
            way=debian
        elif has pacman && [ -f /etc/pacman.conf ]; then
            case $(uname -m) in x86_64|aarch64|armv7l) way=arch ;; esac
        elif has dnf || has zypper; then
            case $(uname -m) in x86_64|aarch64|armv7l|i?86|riscv64) way=fedora ;; esac
        elif has apk; then
            way=alpine
        fi
    fi
    say "Installing AuRecon" "Memasang AuRecon"
    $way
    say "Ready. Type: aurecon" "Siap. Ketik: aurecon"
}

main "$@"
