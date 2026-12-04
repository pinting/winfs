#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
# Fuzzes libluks' parsing of untrusted disk contents with libFuzzer (ASan + UBSan):
#   fuzz_json    the JSON parser and its accessors
#   fuzz_header  luks_read_header on a device made of the input
#   fuzz_unlock  luks_read_header and luks_unlock (costs capped) on a device made of the input
#   fuzz_ext4    WinExt4's core: mount (journal replay included) and walk a device made of the input
# Seeds come from the cryptsetup-made images of the unit tests; corpora grow in
# build/fuzz/corpus_* across runs, crashes land in build/fuzz/crashes.
#
# usage: run_fuzz.sh [SECONDS per target, default 60] [IMAGES dir, default: made by unitgen]
# Needs clang with libFuzzer (Ubuntu: clang libclang-rt-dev), go, cryptsetup.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SRC="$ROOT/luks/src"
SECONDS_PER_TARGET="${1:-60}"
OUT="${FUZZ_OUT:-$ROOT/build/fuzz}"
IMAGES="${2:-}"
mkdir -p "$OUT/crashes" "$OUT/corpus_json" "$OUT/corpus_header" "$OUT/corpus_unlock" "$OUT/corpus_ext4"

INC="-I$SRC/common -I$SRC/lib -I$SRC/lib/argon2"
ARGON2="$SRC/lib/argon2/argon2.c $SRC/lib/argon2/core.c $SRC/lib/argon2/encoding.c $SRC/lib/argon2/opt.c $SRC/lib/argon2/thread.c $SRC/lib/argon2/blake2/blake2b.c"
LIB="$SRC/lib/luks_af.c $SRC/lib/luks_hash.c $SRC/lib/luks_header.c $SRC/lib/luks_json.c $SRC/lib/luks_util.c $SRC/common/luks_crypto.c $SRC/common/sha256.c"
CFLAGS="-g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer"

echo "== building the fuzz targets =="
clang $CFLAGS $INC -o "$OUT/fuzz_json" "$HERE/fuzz_json.c" $LIB $ARGON2 -pthread
clang $CFLAGS $INC -DPARSE_ONLY -o "$OUT/fuzz_header" "$HERE/fuzz_header.c" $LIB $ARGON2 -pthread
clang $CFLAGS $INC -o "$OUT/fuzz_unlock" "$HERE/fuzz_header.c" $LIB $ARGON2 -pthread
E4CORE="$ROOT/ext4/src/core"
E4HOST="$ROOT/tests/unit/ext4/host"
clang $CFLAGS -I"$E4CORE" -I"$E4HOST" -o "$OUT/fuzz_ext4" "$HERE/fuzz_ext4.c" "$E4HOST/os_host.c" "$E4CORE"/*.c -pthread

if [[ -z "$IMAGES" ]]; then
    IMAGES="$OUT/images"
    if [[ ! -f "$IMAGES/manifest.txt" ]]; then
        (cd "$ROOT/tests" && go build -o "$OUT/unitgen" ./cmd/unitgen)
        "$OUT/unitgen" luks-images "$IMAGES" >/dev/null
    fi
fi

echo "== seeds from $IMAGES =="
SEEDS="$OUT/seeds"
rm -rf "$SEEDS"; mkdir -p "$SEEDS/json" "$SEEDS/header" "$SEEDS/unlock" "$SEEDS/ext4"
for img in "$IMAGES"/*.img; do
    n="$(basename "$img" .img)"
    head -c 1048576 "$img" > "$SEEDS/unlock/$n"            # header and key slots (even length: re-signed)
    hdr=4096                                                # LUKS1: the header and the key slot table
    if [[ "$(head -c 6 "$img" | od -An -tx1 | tr -d ' \n')" == "4c554b53babe" ]]; then
        hs=$(( $(od -An -tu8 --endian=big -j8 -N8 "$img") ))
        if (( hs > 4096 && hs <= 4194304 )); then
            hdr=$((2 * hs))                                 # both LUKS2 headers
            dd if="$img" bs=1 skip=4096 count=$((hs - 4096)) status=none | tr -d '\000' > "$SEEDS/json/$n.json"
        fi
    fi
    head -c $hdr "$img" > "$SEEDS/header/$n"
    head -c $((hdr - 1)) "$img" > "$SEEDS/header/$n.raw"     # odd length: checksums as they are
done
# ext4: small images whose metadata fits in their first MiB (the rest is cut off)
mkdir -p "$SEEDS/ext4"
E4SRC="$SEEDS/ext4src"
mkdir -p "$E4SRC/d/e"; echo hi > "$E4SRC/a"; ln -sf a "$E4SRC/l"; seq 1 300 > "$E4SRC/d/e/f"
for i in $(seq 1 80); do : > "$E4SRC/d/n$i"; done
i=0
for o in "" "-O inline_data" "-O ^metadata_csum" "-t ext2" "-O ^has_journal" "-O casefold" "-O ^64bit,^metadata_csum"; do
    img="$SEEDS/ext4/s$i.img"; i=$((i+1))
    truncate -s 4M "$img"
    mkfs.ext4 -q -F -b 1024 -N 128 -J size=1 $o -d "$E4SRC" "$img" 2>/dev/null || mkfs.ext4 -q -F -b 1024 -N 128 $o -d "$E4SRC" "$img" >/dev/null
    e2fsck -fyD "$img" >/dev/null 2>&1 || true
    truncate -s 1M "$img"
done
rm -rf "$E4SRC"
echo "$(ls "$SEEDS/header" | wc -l) header, $(ls "$SEEDS/unlock" | wc -l) unlock, $(ls "$SEEDS/json" | wc -l) JSON seeds"

rc=0
for t in json header unlock ext4; do
    echo "== fuzz_$t: $SECONDS_PER_TARGET s =="
    if ! "$OUT/fuzz_$t" -max_total_time="$SECONDS_PER_TARGET" -timeout=20 -rss_limit_mb=4096 -max_len=1048576 \
        -print_final_stats=1 -artifact_prefix="$OUT/crashes/${t}-" "$OUT/corpus_$t" "$SEEDS/$t" 2> "$OUT/fuzz_$t.log"; then
        echo "fuzz_$t FOUND A PROBLEM:" >&2
        grep -E 'ERROR|SUMMARY|runtime error|Test unit written' "$OUT/fuzz_$t.log" | head -20 >&2
        rc=1
    fi
    grep -E '^stat::number_of_executed_units|^stat::new_units_added|cov: ' "$OUT/fuzz_$t.log" | tail -3
done
[[ $rc == 0 ]] && echo "fuzzing found nothing; corpora in $OUT"
exit $rc
