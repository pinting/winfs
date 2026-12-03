#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
# Downloads DiskIO, the I/O and data-verification engine of the Windows Hardware Lab Kit's
# "Disk Stress" and "Disk Verification" jobs, with the libraries it needs, into
# build/hlk-storage. DiskIO comes from the HLK's "Device.Storage" content; the WTT logging
# libraries it links from "TAEF Tools" (a large package: about 300 MB, downloaded once). The
# files are Microsoft's and are not part of winvol: they are fetched from Microsoft's
# download server, the packages and the files taken from them checked against pinned hashes
# (HLK for Windows 11 24H2/25H2, October 2026 refresh, 10.1.26100.9818).
#
# Needs curl and msitools (msiextract).
set -euo pipefail

cd "$(dirname "$0")/../.."
OUT=build/hlk-storage
BASE="https://download.microsoft.com/download/037e2449-e232-48fa-8d14-2c0929d6134e/KIT_BUNDLE_HLK_MEDIACREATION/Installers"
STOR="HLK Device.Storage Content-x86_en-us.msi"
TAEF="HLK TAEF Tools-x86_en-us.msi"

declare -A PKG=(
    ["$STOR"]=1b3751cd860fe87264e51260e19e882a2f90d201625b8736b7e70e18a795526e
    [084c28d4552bee694921bdd234f9cbb6.cab]=777b9de413c9b01d11415bbe8dcb73acc2af69a7044275080d0ee94376ad243b
    [2278e61b5b39be0734a1502f61c9c5d9.cab]=59ff9fb3508b158cfc9adc83855d52a7fdc78aac42ba8cb352e3ee4356aa3650
    [d43fac590a9ae5c30ec632086ddbb31d.cab]=aa667042154bfa5abb0f159706a20c7c94461daba0b6cc5f59c9e8e842df58dc
    ["$TAEF"]=a09413b4d071ea8f684a30e0fc76414a0df2d68decffbde0af7c5770d3d66d77
)
# the amd64 builds, picked out of the packages by their hashes
declare -A FILES=(
    [DiskIO.exe]=cdfc61c4c4b08987d76a19c5198992ae667923bd9b249fc61e36715ab2eaaf93
    [StorageDevices.dll]=6096c6f21670d86e5ba60d60907583f08b91f90474abc50028a31d08f98fa24b
    [Microsoft.WTT.Log.dll]=d5c5541d73267b758a7f68bc4373ca4e27d5f03cb8ad5e3e376ab5fd0bec5a9c
    [WTTLog.dll]=18d7bf5e0d6dea4068ceaf101956d87cfbd2418b170903eb6fdfaef417c63808
    [WTTlogcm.dll]=ad4d28797f031f3a0eaf2074ee91502c79396d08674d0fd703c59c8dfe00eed5
)

have_all() {
    for f in "${!FILES[@]}"; do
        echo "${FILES[$f]}  $OUT/bin/$f" | sha256sum -c --quiet - >/dev/null 2>&1 || return 1
    done
}

if have_all; then
    echo "$OUT/bin is complete"
    exit 0
fi

command -v msiextract >/dev/null || { echo "fetch-hlk-storage: needs msiextract (apt-get install msitools)" >&2; exit 1; }

# the IFS kit's download may already have this cabinet
mkdir -p "$OUT/pkg"
[ -f build/ifstest/pkg/2278e61b5b39be0734a1502f61c9c5d9.cab ] && [ ! -f "$OUT/pkg/2278e61b5b39be0734a1502f61c9c5d9.cab" ] &&
    cp build/ifstest/pkg/2278e61b5b39be0734a1502f61c9c5d9.cab "$OUT/pkg/"

for f in "${!PKG[@]}"; do
    p="$OUT/pkg/$f"
    if [ ! -f "$p" ] || ! echo "${PKG[$f]}  $p" | sha256sum -c --quiet - 2>/dev/null; then
        echo "downloading $f"
        curl -fsSL -o "$p.part" "$BASE/${f// /%20}"
        mv "$p.part" "$p"
    fi
    echo "${PKG[$f]}  $p" | sha256sum -c --quiet - || { echo "fetch-hlk-storage: $f doesn't match its pinned hash" >&2; exit 1; }
done

rm -rf "$OUT/x" "$OUT/bin"
mkdir -p "$OUT/x/s" "$OUT/x/t" "$OUT/bin"
(cd "$OUT/x/s" && msiextract "../../pkg/$STOR" >/dev/null)
(cd "$OUT/x/t" && msiextract "../../pkg/$TAEF" >/dev/null)

declare -A BYHASH=()
while read -r h p; do
    BYHASH[$h]="$p"
done < <(find "$OUT/x" -type f \( -iname '*.exe' -o -iname '*.dll' \) -print0 | xargs -0 sha256sum)

for f in "${!FILES[@]}"; do
    src="${BYHASH[${FILES[$f]}]:-}"
    [ -n "$src" ] || { echo "fetch-hlk-storage: $f (${FILES[$f]}) isn't in the packages" >&2; exit 1; }
    cp "$src" "$OUT/bin/$f"
done
rm -rf "$OUT/x"
echo "DiskIO in $OUT/bin"
