#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
#
# Builds the native engine for other machines:
#
#   packaging/engine.sh OUT TARGET...
#
# writes OUT/TARGET/aurecon-engine. Linux, macOS and Windows targets need
# cargo-zigbuild and zig; Android targets need the NDK in ANDROID_NDK_HOME.
set -eu

[ $# -ge 2 ] || { sed -n '4,9s/^# \{0,1\}//p' "$0"; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
shift
cd "$(dirname "$0")/../engine"
built=${CARGO_TARGET_DIR:-target}

for target; do
    file=aurecon-engine
    case $target in
    *windows*) file=aurecon-engine.exe ;;
    esac
    case $target in
    *android*)
        tools=$(ls -d "${ANDROID_NDK_HOME:?where is the NDK?}"/toolchains/llvm/prebuilt/*/bin | head -n 1)
        prefix=$target
        [ "$target" = armv7-linux-androideabi ] && prefix=armv7a-linux-androideabi
        lower=$(echo "$target" | tr - _)
        upper=$(echo "$lower" | tr '[:lower:]' '[:upper:]')
        # Android 7 is the oldest system Termux runs on.
        env "CC_$lower=$tools/${prefix}24-clang" "AR_$lower=$tools/llvm-ar" \
            "CARGO_TARGET_${upper}_LINKER=$tools/${prefix}24-clang" \
            cargo build --release --locked --target "$target"
        ;;
    *)
        cargo zigbuild --release --locked --target "$target"
        ;;
    esac
    case $target in
    *windows*) # the program people start; the engine works behind it
        cargo zigbuild --release --locked --target "$target" --manifest-path ../packaging/windows/Cargo.toml --target-dir "$built"
        mkdir -p "$out/$target"
        cp "$built/$target/release/aurecon.exe" "$out/$target/"
        ;;
    esac
    mkdir -p "$out/$target"
    cp "$built/$target/release/$file" "$out/$target/$file"
    echo "$target: $(wc -c < "$out/$target/$file") bytes"
done
