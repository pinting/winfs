#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
# Downloads Microsoft's IFS test kit (IfsTest.exe, part of the Windows Hardware Lab Kit's
# "Filter.Driver" content) and unpacks the amd64 kit into build/ifstest/kit. The files are
# Microsoft's and are not part of winvol: they are fetched from Microsoft's download server
# and checked against pinned hashes (those of the HLK for Windows 11 24H2/25H2, October 2026
# refresh, 10.1.26100.9818).
#
# Needs curl and msitools (msiextract).
set -euo pipefail

cd "$(dirname "$0")/../.."
OUT=build/ifstest
KIT="$OUT/kit"
BASE="https://download.microsoft.com/download/037e2449-e232-48fa-8d14-2c0929d6134e/KIT_BUNDLE_HLK_MEDIACREATION/Installers"
MSI="HLK Filter.Driver Content-x86_en-us.msi"

declare -A SHA=(
    ["$MSI"]=dc154993e41d5934548fbfe31057d7729e41047a29b99f21fbc726bea51a89fd
    [a71d6782d8573a0654145c06c27cc3b3.cab]=bab8e5e8aaf6353bcdaa2856afd6de4d4e6459c8ff688d88f2c70bce1b750e1f
    [ba00d40293767a06f41411d7a914cca2.cab]=85cd3484a6daee3d0c16328d1d027965dbd900b385a72e7367efa7c529b59382
    [ba6c54205789145a9ab50b14a0024a97.cab]=1f63bfaac6b7762719c247dd68dac89d4bbb740a63b225874192e746d75aff7e
)

if [ -f "$KIT/ifstest.exe" ]; then
    echo "$KIT/ifstest.exe is there"
    exit 0
fi

command -v msiextract >/dev/null || { echo "fetch-ifstest: needs msiextract (apt-get install msitools)" >&2; exit 1; }

mkdir -p "$OUT/pkg"
for f in "${!SHA[@]}"; do
    p="$OUT/pkg/$f"
    if [ ! -f "$p" ] || ! echo "${SHA[$f]}  $p" | sha256sum -c --quiet - 2>/dev/null; then
        echo "downloading $f"
        curl -fsSL -o "$p.part" "$BASE/${f// /%20}"
        mv "$p.part" "$p"
    fi
    echo "${SHA[$f]}  $p" | sha256sum -c --quiet - || { echo "fetch-ifstest: $f doesn't match its pinned hash" >&2; exit 1; }
done

rm -rf "$OUT/x"
mkdir -p "$OUT/x"
(cd "$OUT/x" && msiextract "../pkg/$MSI" >/dev/null)

src=$(find "$OUT/x" -ipath '*/amd64/nttest/basetest/core_file_services/ifs_test_kit' -type d | head -1)
[ -n "$src" ] && [ -f "$src/ifstest.exe" ] || { echo "fetch-ifstest: no amd64 ifs_test_kit in the package" >&2; exit 1; }

rm -rf "$KIT"
cp -r "$src" "$KIT"
rm -rf "$OUT/x"
echo "IFS test kit in $KIT"
