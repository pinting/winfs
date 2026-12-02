#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
# Host-side unit tests: crypto engine KATs/oracle vectors and libluks against real
# cryptsetup-made images.
#
# Needs: gcc, cryptsetup, python3 with the 'cryptography' package
# (PYTHON=/path/to/python to choose the interpreter).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/../../luks/src" && pwd)"
PYTHON="${PYTHON:-python3}"
WORK="${WORK:-$(mktemp -d)}"
mkdir -p "$WORK"
INC="-I$SRC/common -I$SRC/lib -I$SRC/lib/argon2"
ARGON2="$SRC/lib/argon2/argon2.c $SRC/lib/argon2/core.c $SRC/lib/argon2/encoding.c $SRC/lib/argon2/opt.c $SRC/lib/argon2/thread.c $SRC/lib/argon2/blake2/blake2b.c"
LIB="$SRC/lib/luks_af.c $SRC/lib/luks_hash.c $SRC/lib/luks_header.c $SRC/lib/luks_json.c $SRC/lib/luks_util.c $SRC/common/luks_crypto.c $SRC/common/sha256.c"

"$PYTHON" "$HERE/gen_crypto_vectors.py" > "$WORK/vectors.txt"
"$PYTHON" "$HERE/gen_luks_images.py" "$WORK/images"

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

echo "host tests passed; work directory: $WORK"
