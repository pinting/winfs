#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
# Fetches the third-party file system test suites that T23 runs on a WinLUKS volume, into
# build/fstests. None of them is part of winvol; each is pinned by its hash.
#
#   winfsp-tests   WinFsp's test suite (external mode: tests the file system of the current
#                  directory), from the WinFsp 2.2 release (GPLv3). It links winfsp-x64.dll,
#                  taken from the WinFsp installer; the WinFsp driver isn't needed.
#   winfstest      black-box Win32 file system tests from billziss-gh/secfs.test (BSD-style
#                  licence), built here with MinGW-w64. Its harness is Python 2: it gets a
#                  mechanical port to Python 3, and the Windows embeddable Python runs it.
#   fsx            the Windows port of Apple's fsx in the same repository (what WinFsp's CI
#                  runs), built here with MinGW-w64 (APSL 2.0).
#
# Needs curl, msitools (msiextract), 7z and x86_64-w64-mingw32-gcc.
set -euo pipefail

cd "$(dirname "$0")/../.."
OUT=build/fstests
DL="$OUT/dl"
mkdir -p "$DL"

fetch() {   # url file sha256
    local p="$DL/$2"
    if [ ! -f "$p" ] || ! echo "$3  $p" | sha256sum -c --quiet - 2>/dev/null; then
        echo "downloading $2"
        curl -fsSL -o "$p.part" "$1"
        mv "$p.part" "$p"
    fi
    echo "$3  $p" | sha256sum -c --quiet - || { echo "fetch-fstests: $2 doesn't match its pinned hash" >&2; exit 1; }
}

WINFSP=https://github.com/winfsp/winfsp/releases/download/v2.2
SECFS_COMMIT=edf5eb4a108bfb41073f765aef0cdd32bb3ee1ed
PYV=3.13.9

fetch "$WINFSP/winfsp-tests-2.2.26323.zip" winfsp-tests.zip 17bdae984b2683f9a6e37d3b2d394c7fbd71cb9295c4b450370641648a8a0276
fetch "$WINFSP/winfsp-2.2.26323.msi" winfsp.msi 36ce01f9eedbbe6842b7fb4bedc79d7d4f71983e8aceb6877b46a07b331c7e19
fetch "https://codeload.github.com/billziss-gh/secfs.test/tar.gz/$SECFS_COMMIT" secfs.tar.gz \
    b733bf40549631cfe568083f5ed2e3ab83362c2f4f53e07549ad34c674f20c9c
fetch "https://www.python.org/ftp/python/$PYV/python-$PYV-embed-amd64.zip" python-embed.zip \
    91d828c2da3a029b41699e918674a0cb379c02cf20dab9c501306885f837402a

# winfsp-tests
rm -rf "$OUT/winfsp" "$OUT/x"
mkdir -p "$OUT/winfsp" "$OUT/x"
7z x -y -o"$OUT/winfsp" "$DL/winfsp-tests.zip" winfsp-tests-x64.exe License.txt >/dev/null
(cd "$OUT/x" && msiextract "../dl/winfsp.msi" >/dev/null)
cp "$(find "$OUT/x" -name winfsp-x64.dll | head -1)" "$OUT/winfsp/"
rm -rf "$OUT/x"

# winfstest
rm -rf "$OUT/winfstest" "$OUT/fsx" "$OUT/src"
mkdir -p "$OUT/src" "$OUT/winfstest"
tar xzf "$DL/secfs.tar.gz" -C "$OUT/src" --strip-components=1
W="$OUT/src/winfstest"
python3 - "$W" <<'EOF'
import os, re, sys
w = sys.argv[1]

# MinGW-w64: MSVC's L#x token pasting, wcstoull, error names its winerror.h lacks
c = open(os.path.join(w, "winfstest.c")).read()
c = c.replace("{ L#n,", "{ WL_WIDEN(#n),")
c = c.replace("#define SYM(n)", "#define WL_WIDEN2(x) L##x\n#define WL_WIDEN(x) WL_WIDEN2(x)\n#define SYM(n)", 1)
c = re.sub(r"\bwcstoull\(", "_wcstoui64(", c)
open(os.path.join(w, "winfstest.c"), "w").write(c)
hdr = open("/usr/x86_64-w64-mingw32/include/winerror.h", errors="replace").read()
defined = set(re.findall(r"#define\s+(\w+)", hdr))
lines = [l for l in open(os.path.join(w, "winerror.i")).read().splitlines()
         if not (re.search(r"ERR\((\w+)\)", l) and re.search(r"ERR\((\w+)\)", l).group(1) not in defined)]
open(os.path.join(w, "winerror.i"), "w").write("\n".join(lines) + "\n")

# Python 2 -> 3, for the few constructs the harness and the tests use
def port(text):
    text = re.sub(r'^(\s*)print >>sys\.stderr, (.*)$', r'\1print(\2, file=sys.stderr)', text, flags=re.M)
    text = re.sub(r'^(\s*)print >>sys\.stderr$', r'\1print(file=sys.stderr)', text, flags=re.M)
    text = re.sub(r'^(\s*)print (.+)$', r'\1print(\2)', text, flags=re.M)
    text = re.sub(r'except (\w+(?:\.\w+)*), (\w+):', r'except \1 as \2:', text)
    text = re.sub(r'\bxrange\(', 'range(', text)
    return text
p = os.path.join(w, "winfstest.py")
t = port(open(p).read())
t = t.replace("stdin=subprocess.PIPE, stdout=subprocess.PIPE)",
              "stdin=subprocess.PIPE, stdout=subprocess.PIPE, universal_newlines=True)")
open(p, "w").write(t)
for d, _, files in os.walk(os.path.join(w, "t")):
    for f in files:
        if f.endswith(".t"):
            p = os.path.join(d, f)
            t = port(open(p).read())
            open(p, "w").write(t)
EOF
cat > "$OUT/src/winfstest_mingw.h" <<'EOF'
/* For building winfstest with MinGW-w64: what MSVC's SDK headers give it. */
#include <windows.h>
typedef struct _REPARSE_DATA_BUFFER {
    ULONG ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    union {
        struct {
            USHORT SubstituteNameOffset, SubstituteNameLength, PrintNameOffset, PrintNameLength;
            ULONG Flags;
            WCHAR PathBuffer[1];
        } SymbolicLinkReparseBuffer;
        struct {
            USHORT SubstituteNameOffset, SubstituteNameLength, PrintNameOffset, PrintNameLength;
            WCHAR PathBuffer[1];
        } MountPointReparseBuffer;
        struct {
            UCHAR DataBuffer[1];
        } GenericReparseBuffer;
    };
} REPARSE_DATA_BUFFER, *PREPARSE_DATA_BUFFER;
EOF
# fsx: MinGW-w64 has getopt_long and _crt_signal_t's equivalent; UCRT's internal errno
# mapping isn't exported (only error messages use it)
F="$OUT/src/fstools/src/fsx"
python3 - "$F/fsx.c" <<'PYEOF'
import sys
p = sys.argv[1]
s = open(p).read()
for old, new in (("(_crt_signal_t)func", "(__p_sig_fn_t)func"),
                 ("\tvoid __cdecl __acrt_errno_map_os_error(unsigned long const oserrno);\n"
                  "\t__acrt_errno_map_os_error(0 == err ? GetLastError() : err);", "\t(void)err;\n\terrno = EIO;"),
                 ("static inline int getopt_long(int argc, char **argv, char *optstring,\n"
                  "    const struct option *longopts, int *longindex)\n{\n    return getopt(argc, argv, optstring);\n}\n", "")):
    assert s.count(old) == 1, old
    s = s.replace(old, new)
open(p, "w").write(s)
PYEOF
cat > "$F/mingw_shim.c" <<'CEOF'
#include <errno.h>
long random(void);
int __cdecl __acrt_errno_from_os_error(unsigned long e) { (void)e; return EIO; }
#include "win/random.c"
CEOF
mkdir -p "$OUT/fsx"
x86_64-w64-mingw32-gcc -O2 -w -include stdint.h -I"$F" -o "$OUT/fsx/fsx.exe" "$F/fsx.c" "$F/win/getopt.c" "$F/win/mman.c" \
    "$F/mingw_shim.c" -lntdll

x86_64-w64-mingw32-gcc -O2 -municode -include "$OUT/src/winfstest_mingw.h" -I"$W" -o "$OUT/winfstest/winfstest.exe" \
    "$W/winfstest.c" -lntdll
cp "$W/winfstest.py" "$W/License" "$OUT/winfstest/"
cp -r "$W/t" "$OUT/winfstest/"
rm -rf "$OUT/src"

# the Windows embeddable Python that runs winfstest's tests
rm -rf "$OUT/python"
mkdir -p "$OUT/python"
7z x -y -o"$OUT/python" "$DL/python-embed.zip" >/dev/null

echo "file system test suites in $OUT"
