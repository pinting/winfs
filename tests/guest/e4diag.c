// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// e4diag: WinExt4's diagnostics, through its control device \\.\WinExt4 (administrators).
//
//   e4diag stats    driver counters (mounted volumes, outstanding pool allocations, errors)
//   e4diag log      the driver's debug log since the last read
//   e4diag volumes  the mounted ext4 volumes, one per line: volume GUID path, the disk and
//                   partition number under it, drive letters and mount points, label
//   e4diag walk DIR the tree under DIR in the manifest format of the host's e4walk (path,
//                   type, perm, uid, gid, inode, size, crc32c/->target/major,minor,
//                   user xattrs, mtime, links), read through the Windows APIs: the VM tests
//                   compare it with what the core reads from the same image on the host
//
// Exit codes: 0 success, 1 usage, 2 the driver isn't loaded, 3 other errors.

#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <winternl.h>
#include <io.h>
#include <fcntl.h>

#include "../../ext4/src/include/winext4_ioctl.h"

static HANDLE open_driver(void) {
    HANDLE h = CreateFileW(L"\\\\.\\WinExt4", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "can't open \\\\.\\WinExt4: error %lu (is winext4 loaded?)\n", GetLastError());
        exit(2);
    }
    return h;
}

static int stats(void) {
    HANDLE h = open_driver();
    winext4_stats st;
    DWORD ret;

    if (!DeviceIoControl(h, IOCTL_WINEXT4_GET_STATS, NULL, 0, &st, sizeof(st), &ret, NULL)) {
        fprintf(stderr, "IOCTL_WINEXT4_GET_STATS: error %lu\n", GetLastError());
        return 3;
    }
    printf("version=%s\nmounted=%u\nvolume_devices=%u\nself_test_failures=%u\npool_allocations=%lld\npool_bytes=%lld\n"
           "corruption_errors=%llu\nio_errors=%llu\n",
           st.version_string, st.mounted, st.volume_devices, st.self_test_failures, (long long)st.pool_allocations,
           (long long)st.pool_bytes, (unsigned long long)st.corruption_errors, (unsigned long long)st.io_errors);
    CloseHandle(h);
    return 0;
}

static int read_log(void) {
    HANDLE h = open_driver();
    static char buf[65536];
    DWORD ret;

    for (;;) {
        BOOL ok = DeviceIoControl(h, IOCTL_WINEXT4_READ_LOG, NULL, 0, buf, sizeof(buf), &ret, NULL);
        DWORD err = ok ? 0 : GetLastError();
        if (!ok && err != ERROR_MORE_DATA) {
            fprintf(stderr, "IOCTL_WINEXT4_READ_LOG: error %lu\n", err);
            return 3;
        }
        fwrite(buf, 1, ret, stdout);
        if (ok)
            break;
    }
    CloseHandle(h);
    return 0;
}

/* ------------------------------------------------------------------------
 * walk
 * ------------------------------------------------------------------------ */

typedef struct {
    LARGE_INTEGER FileId, CreationTime, LastAccessTime, LastWriteTime, ChangeTime, AllocationSize, EndOfFile;
    ULONG FileAttributes, ReparseTag, NumberOfLinks;
    ACCESS_MASK EffectiveAccess;
    ULONG LxFlags, LxUid, LxGid, LxMode, LxDeviceIdMajor, LxDeviceIdMinor;
} stat_lx;

typedef struct {
    ULONG NextEntryOffset;
    UCHAR Flags, EaNameLength;
    USHORT EaValueLength;
    CHAR EaName[1];
} full_ea;

typedef NTSTATUS(NTAPI* query_info_fn)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
typedef NTSTATUS(NTAPI* query_ea_fn)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, BOOLEAN, PVOID, ULONG, PULONG, BOOLEAN);
static query_info_fn nt_query_info;
static query_ea_fn nt_query_ea;

static uint32_t crc_table[256];

static void crc_init(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = c & 1 ? (c >> 1) ^ 0x82F63B78 : c >> 1;
        crc_table[i] = c;
    }
}

static uint32_t crc32c(uint32_t c, const void* p, size_t n) {
    const uint8_t* b = p;
    while (n--)
        c = crc_table[(c ^ *b++) & 0xFF] ^ (c >> 8);
    return c;
}

/* a name as ext4 stores it: the driver's escapes undone (U+DC80..U+DCFF: a byte that
 * isn't UTF-8; U+F001..U+F07F: a character Windows forbids), the rest UTF-8 */
static size_t name_bytes(const wchar_t* w, size_t n, char* out) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        uint32_t c = w[i];
        if (c >= 0xDC80 && c <= 0xDCFF) {
            out[o++] = (char)(c - 0xDC00);
            continue;
        }
        if (c >= 0xF001 && c <= 0xF07F) {
            out[o++] = (char)(c - 0xF000);
            continue;
        }
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < n && w[i + 1] >= 0xDC00 && w[i + 1] <= 0xDFFF) {
            c = 0x10000 + ((c - 0xD800) << 10) + (w[i + 1] - 0xDC00);
            i++;
        }
        if (c < 0x80)
            out[o++] = (char)c;
        else if (c < 0x800) {
            out[o++] = (char)(0xC0 | c >> 6);
            out[o++] = (char)(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            out[o++] = (char)(0xE0 | c >> 12);
            out[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (c & 0x3F));
        } else {
            out[o++] = (char)(0xF0 | c >> 18);
            out[o++] = (char)(0x80 | ((c >> 12) & 0x3F));
            out[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (c & 0x3F));
        }
    }
    out[o] = 0;
    return o;
}

static char type_char(ULONG mode) {
    switch (mode & 0170000) {
    case 0100000: return 'f';
    case 0040000: return 'd';
    case 0120000: return 'l';
    case 0020000: return 'c';
    case 0060000: return 'b';
    case 0010000: return 'p';
    case 0140000: return 's';
    }
    return '?';
}

static int cmp_str(const void* a, const void* b) { return strcmp(*(char* const*)a, *(char* const*)b); }

/* user.NAME=size:crc;... sorted, or - */
static void xattrs(HANDLE h, char* out, size_t outlen) {
    static uint8_t buf[256 * 1024];
    char* items[512];
    int n = 0;
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = nt_query_ea(h, &iosb, buf, sizeof(buf), FALSE, NULL, 0, NULL, TRUE);

    strcpy(out, "-");
    if (st < 0)
        return;
    for (full_ea* e = (full_ea*)buf;; e = (full_ea*)((uint8_t*)e + e->NextEntryOffset)) {
        const uint8_t* v = (const uint8_t*)e->EaName + e->EaNameLength + 1;
        char* s = malloc(400);
        snprintf(s, 400, "user.%.*s=%u:%08x", e->EaNameLength, e->EaName, e->EaValueLength,
                 crc32c(~0u, v, e->EaValueLength) ^ ~0u);
        if (n < 512)
            items[n++] = s;
        else
            free(s);
        if (!e->NextEntryOffset)
            break;
    }
    if (!n)
        return;
    qsort(items, n, sizeof(*items), cmp_str);
    out[0] = 0;
    for (int i = 0; i < n; i++) {
        if (i)
            strncat(out, ";", outlen - strlen(out) - 1);
        strncat(out, items[i], outlen - strlen(out) - 1);
        free(items[i]);
    }
}

typedef struct {
    ULONG ReparseTag;
    USHORT ReparseDataLength, Reserved;
    union {
        struct {
            USHORT SubstituteNameOffset, SubstituteNameLength, PrintNameOffset, PrintNameLength;
            ULONG Flags;
            WCHAR PathBuffer[1];
        } sym;
        UCHAR data[1];
    };
} reparse_buf;

/* ->target of a symlink, from its reparse point */
static void link_target(HANDLE h, char* out, size_t outlen) {
    static uint8_t buf[16384 + 64];
    DWORD ret;
    reparse_buf* r = (reparse_buf*)buf;

    strcpy(out, "->?");
    if (!DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, buf, sizeof(buf), &ret, NULL))
        return;
    if (r->ReparseTag == IO_REPARSE_TAG_SYMLINK) {
        const wchar_t* w = (const wchar_t*)((uint8_t*)r->sym.PathBuffer + r->sym.SubstituteNameOffset);
        size_t n = r->sym.SubstituteNameLength / 2, o = 2;
        out[0] = '-';
        out[1] = '>';
        /* component by component: '\' separates, everything else goes through the name policy */
        size_t start = 0;
        for (size_t i = 0; i <= n; i++) {
            if (i == n || w[i] == L'\\') {
                if (o + 4 * (i - start) + 2 > outlen)
                    break;
                o += name_bytes(w + start, i - start, out + o);
                if (i < n)
                    out[o++] = '/';
                start = i + 1;
            }
        }
        out[o] = 0;
    } else if (r->ReparseTag == 0xA000001D && r->ReparseDataLength >= 4) {
        size_t n = r->ReparseDataLength - 4;
        if (n + 3 > outlen)
            n = outlen - 3;
        snprintf(out, outlen, "->%.*s", (int)n, (const char*)r->data + 4);
    }
}

static int walk_errors;

static void walk_dir(const wchar_t* full, const char* rel) {
    size_t flen = wcslen(full);
    wchar_t* pat = malloc((flen + 3) * sizeof(wchar_t));
    WIN32_FIND_DATAW fd;
    HANDLE f;

    swprintf(pat, flen + 3, L"%ls\\*", full);
    f = FindFirstFileExW(pat, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    free(pat);
    if (f == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "listing %ls: error %lu\n", full, GetLastError());
        walk_errors++;
        return;
    }
    do {
        static char name[1024], content[20000], xa[16384]; /* not needed once the line is out */
        char path[8192];
        wchar_t* child;
        size_t clen;
        HANDLE h;
        stat_lx lx;
        IO_STATUS_BLOCK iosb;
        NTSTATUS st;
        long long sec;
        unsigned nsec;
        char t;

        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L".."))
            continue;
        name_bytes(fd.cFileName, wcslen(fd.cFileName), name);
        snprintf(path, sizeof(path), "%s%s%s", rel, *rel ? "/" : "", name);
        clen = flen + wcslen(fd.cFileName) + 2;
        child = malloc(clen * sizeof(wchar_t));
        swprintf(child, clen, L"%ls\\%ls", full, fd.cFileName);

        h = CreateFileW(child, FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "opening %s: error %lu\n", path, GetLastError());
            walk_errors++;
            free(child);
            continue;
        }
        st = nt_query_info(h, &iosb, &lx, sizeof(lx), 70 /* FileStatLxInformation */);
        if (st < 0) {
            fprintf(stderr, "%s: FileStatLxInformation: %08lx\n", path, (unsigned long)st);
            walk_errors++;
            CloseHandle(h);
            free(child);
            continue;
        }
        t = type_char(lx.LxMode);
        strcpy(content, "-");
        if (t == 'f') {
            HANDLE d = CreateFileW(child, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                                   FILE_FLAG_SEQUENTIAL_SCAN, NULL);
            if (d == INVALID_HANDLE_VALUE)
                snprintf(content, sizeof(content), "!%lu", GetLastError());
            else {
                static uint8_t buf[1 << 20];
                uint32_t c = ~0u;
                DWORD got;
                while (ReadFile(d, buf, sizeof(buf), &got, NULL) && got)
                    c = crc32c(c, buf, got);
                snprintf(content, sizeof(content), "%08x", c ^ ~0u);
                CloseHandle(d);
            }
        } else if (t == 'l')
            link_target(h, content, sizeof(content));
        else if (t == 'c' || t == 'b')
            snprintf(content, sizeof(content), "%lu,%lu", lx.LxDeviceIdMajor, lx.LxDeviceIdMinor);
        xattrs(h, xa, sizeof(xa));
        CloseHandle(h);

        /* 100 ns units since 1601 → seconds and nanoseconds since 1970 */
        {
            long long ticks = lx.LastWriteTime.QuadPart - 116444736000000000LL;
            sec = ticks >= 0 ? ticks / 10000000 : -((-ticks + 9999999) / 10000000);
            nsec = (unsigned)((ticks - sec * 10000000) * 100);
        }
        printf("%s\t%c\t%04lo\t%lu\t%lu\t%llu\t%lld\t%s\t%s\t%lld.%09u\t%lu\n", path, t, lx.LxMode & 07777, lx.LxUid,
               lx.LxGid, (unsigned long long)lx.FileId.QuadPart, (long long)lx.EndOfFile.QuadPart, content, xa, sec, nsec,
               lx.NumberOfLinks);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
            walk_dir(child, path);
        free(child);
    } while (FindNextFileW(f, &fd));
    if (GetLastError() != ERROR_NO_MORE_FILES) {
        fprintf(stderr, "listing %ls: error %lu\n", full, GetLastError());
        walk_errors++;
    }
    FindClose(f);
}

static int walk(const wchar_t* root) {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    wchar_t* full;
    size_t n;

    nt_query_info = (query_info_fn)(void*)GetProcAddress(nt, "NtQueryInformationFile");
    nt_query_ea = (query_ea_fn)(void*)GetProcAddress(nt, "NtQueryEaFile");
    crc_init();
    _setmode(_fileno(stdout), 0x8000 /* _O_BINARY */);
    /* \\?\ paths: names are passed as they are (trailing dots and spaces, no MAX_PATH) */
    n = wcslen(root) + 8;
    full = malloc(n * sizeof(wchar_t));
    swprintf(full, n, L"\\\\?\\%ls", root);
    while (wcslen(full) > 4 && full[wcslen(full) - 1] == L'\\')
        full[wcslen(full) - 1] = 0;
    walk_dir(full, "");
    free(full);
    fflush(stdout);
    return walk_errors ? 3 : 0;
}

/* ------------------------------------------------------------------------
 * volumes
 * ------------------------------------------------------------------------ */

static int volumes(void) {
    wchar_t name[MAX_PATH], fsname[64], label[MAX_PATH + 1], paths[4096];
    HANDLE f = FindFirstVolumeW(name, MAX_PATH);

    if (f == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "FindFirstVolume: error %lu\n", GetLastError());
        return 3;
    }
    do {
        DWORD serial, maxlen, flags, ret;
        STORAGE_DEVICE_NUMBER dn = { 0 };
        wchar_t dev[MAX_PATH];
        HANDLE h;
        size_t n = wcslen(name);

        if (!GetVolumeInformationW(name, label, MAX_PATH + 1, &serial, &maxlen, &flags, fsname, 64) || wcscmp(fsname, L"ext4"))
            continue;
        wcscpy(dev, name);
        if (n && dev[n - 1] == L'\\')
            dev[n - 1] = 0;
        dn.DeviceNumber = dn.PartitionNumber = (DWORD)-1;
        h = CreateFileW(dev, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, NULL, 0, &dn, sizeof(dn), &ret, NULL);
            CloseHandle(h);
        }
        paths[0] = paths[1] = 0;
        GetVolumePathNamesForVolumeNameW(name, paths, 4096, &ret);
        printf("VOL %ls disk=%ld part=%ld paths=", name, (long)dn.DeviceNumber, (long)dn.PartitionNumber);
        for (wchar_t* p = paths; *p; p += wcslen(p) + 1)
            printf("%ls%ls", p == paths ? L"" : L"|", p);
        printf(" serial=%08lx label=%ls\n", serial, label);
    } while (FindNextVolumeW(f, name, MAX_PATH));
    FindVolumeClose(f);
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && !wcscmp(argv[1], L"volumes"))
        return volumes();
    if (argc == 3 && !wcscmp(argv[1], L"walk"))
        return walk(argv[2]);
    if (argc == 2 && !wcscmp(argv[1], L"stats"))
        return stats();
    if (argc == 2 && !wcscmp(argv[1], L"log"))
        return read_log();
    fprintf(stderr, "usage: e4diag stats | log | volumes | walk DIR\n");
    return 1;
}
