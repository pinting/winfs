#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
# Host-side unit tests: crypto engine KATs/oracle vectors and libluks against real
# cryptsetup-made images.
#
# Needs: gcc, go, cryptsetup, mkfs.{ntfs,exfat,vfat,ext4}, sgdisk, sfdisk. The inputs (vectors,
# images) come from tests/cmd/unitgen.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/../../luks/src" && pwd)"
WORK="${WORK:-$(mktemp -d)}"
mkdir -p "$WORK"
INC="-I$SRC/common -I$SRC/lib -I$SRC/lib/argon2"
ARGON2="$SRC/lib/argon2/argon2.c $SRC/lib/argon2/core.c $SRC/lib/argon2/encoding.c $SRC/lib/argon2/opt.c $SRC/lib/argon2/thread.c $SRC/lib/argon2/blake2/blake2b.c"
LIB="$SRC/lib/luks_af.c $SRC/lib/luks_hash.c $SRC/lib/luks_header.c $SRC/lib/luks_json.c $SRC/lib/luks_util.c $SRC/common/luks_crypto.c $SRC/common/sha256.c"

(cd "$HERE/.." && go build -o "$WORK/unitgen" ./cmd/unitgen)
"$WORK/unitgen" crypto-vectors > "$WORK/vectors.txt"
"$WORK/unitgen" luks-images "$WORK/images"
# the driver's self-test vectors are committed: they must be what unitgen makes
"$WORK/unitgen" selftest | diff -u "$SRC/common/luks_selftest_vectors.h" - >/dev/null || {
    echo "luks/src/common/luks_selftest_vectors.h is stale: tests/cmd/unitgen selftest > luks/src/common/luks_selftest_vectors.h" >&2; exit 1; }

# Sanitizer build, then the release build's -O3 without sanitizers: UBSan's
# instrumentation hides optimizer-exploited UB (the old sha256.c schedule bug).
for flavor in asan o3; do
    if [[ $flavor == asan ]]; then
        CFLAGS="-O2 -g -Wall -Wextra -fsanitize=address,undefined -fno-omit-frame-pointer"
    else
        CFLAGS="-O3 -Wall -Wextra"
    fi
    echo "== crypto engine ($flavor) =="
    gcc $CFLAGS $INC -o "$WORK/luks_crypto_test_$flavor" "$HERE/luks_crypto_test.c" "$SRC/common/sha256.c"
    "$WORK/luks_crypto_test_$flavor" "$WORK/vectors.txt"
    echo "== driver crypto self-test ($flavor) =="
    gcc $CFLAGS $INC -o "$WORK/selftest_$flavor" "$HERE/selftest_main.c" "$SRC/common/luks_crypto.c" "$SRC/common/luks_selftest.c" "$SRC/common/sha256.c"
    "$WORK/selftest_$flavor"
    echo "== libluks ($flavor) =="
    gcc $CFLAGS $INC -pthread -o "$WORK/luks_user_test_$flavor" "$HERE/luks_user_test.c" $LIB $ARGON2
    "$WORK/luks_user_test_$flavor" "$WORK/images/manifest.txt"
done

echo "== detached-header device check =="
F="$WORK/foreign"
rm -rf "$F"; mkdir -p "$F"
gcc -O2 -Wall -Wextra -fsanitize=address,undefined $INC -o "$F/test" "$HERE/luks_foreign_test.c" "$SRC/common/luks_foreign.c"
mk() { truncate -s 64M "$F/$1"; }
mk ntfs; mkfs.ntfs -q -F -f "$F/ntfs" >/dev/null 2>&1
mk exfat; mkfs.exfat "$F/exfat" >/dev/null
mk fat32; mkfs.vfat -F 32 "$F/fat32" >/dev/null
mk fat16; mkfs.vfat -F 16 "$F/fat16" >/dev/null
mk ext4; mkfs.ext4 -q -F "$F/ext4" >/dev/null
mk gpt; sgdisk -n 1:2048:+16M -t 1:8300 "$F/gpt" >/dev/null
mk mbr; echo 'start=2048, size=32768, type=83' | sfdisk -q "$F/mbr" >/dev/null
mk luks; echo -n pw | cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file - "$F/luks"
mk zero
head -c 64M /dev/urandom > "$F/random"
uuid=$(cryptsetup luksUUID "$F/luks" | tr -d -)
"$F/test" 512 - found "$F"/ntfs "$F"/exfat "$F"/fat32 "$F"/fat16 "$F"/ext4 "$F"/gpt "$F"/mbr "$F"/luks
"$F/test" 4096 - found "$F"/gpt "$F"/mbr
"$F/test" 512 "$uuid" clean "$F"/luks "$F"/zero "$F"/random
"$F/test" random

echo "host tests passed; work directory: $WORK"
