// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// e4diag: WinExt4's diagnostics, through its control device \\.\WinExt4 (administrators).
//
//   e4diag stats    driver counters (mounted volumes, outstanding pool allocations, errors)
//   e4diag log      the driver's debug log since the last read
//
// Exit codes: 0 success, 1 usage, 2 the driver isn't loaded, 3 other errors.

#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdint.h>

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

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && !wcscmp(argv[1], L"stats"))
        return stats();
    if (argc == 2 && !wcscmp(argv[1], L"log"))
        return read_log();
    fprintf(stderr, "usage: e4diag stats | log\n");
    return 1;
}
