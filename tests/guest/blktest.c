/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Block-level data integrity exerciser for the WinLUKS integration tests (runs in the Windows VM).
 *
 *   blktest run <device> <seed> <epochs> <ios> <threads> <max_sectors> <trims> <acklog|-> <map_out|-> [flags]
 *       Epoch e (1..epochs) writes up to <ios> non-overlapping random extents of 1..max_sectors
 *       sectors with generation e (the content of every 512-byte unit is a function of seed, unit
 *       and generation), from <threads> threads at once through one overlapped handle, while the
 *       same threads read back and check extents the epoch doesn't touch. Then up to <trims>
 *       random extents are TRIMmed (their content becomes undefined), the volume is flushed and
 *       "E <e>" is appended to acklog (write-through + flush, on another volume).
 *       The schedule depends only on seed and the device geometry: winluks_testlib.blk_replay()
 *       recomputes it, so after a power cut the host knows what every unit may contain.
 *       Flags: --verify-start  check the whole device against generation 0 first
 *              --verify-end    check the whole device at the end
 *              --no-flush      don't flush after each epoch (acklog is then meaningless)
 *              --fresh         the initial content is unknown (e.g. a file system was there):
 *                              only units written by this run are checked
 *       map_out gets the final generation of every unit, run-length encoded: "start count gen"
 *       (gen 4294967295: trimmed, content undefined).
 *
 *   blktest verify <device> <seed> <map_in>
 *       Checks the whole device against a map.
 *
 *   blktest edge <device>
 *       Bounds and alignment: the last sector is readable and writable; I/O past the end, across
 *       the end, at an offset or with a length that isn't a multiple of the sector size fails.
 *
 *   blktest info <device>
 *       Prints the size and sector size.
 *
 * <device> is \\.\X: or \\?\GLOBALROOT\Device\WinLuksVolumeN. It is locked and dismounted first.
 * Exit code 0 means success; anything else is a failure, explained on stdout.
 * The generators must stay in sync with winluks_testlib.py. */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define UNIT 512
#define TRIMMED 0xffffffffu
#define MAX_THREADS 64

/* ---- deterministic schedule (xorshift64*) and content (splitmix64) ---- */

typedef struct {
    uint64_t x;
} rng_t;

static void rng_init(rng_t* r, uint64_t seed, uint64_t stream) {
    r->x = seed * 0x9E3779B97F4A7C15ULL + (stream + 1) * 0xD1B54A32D192ED03ULL;
    if (r->x == 0)
        r->x = 1;
}

static uint64_t rng_next(rng_t* r) {
    uint64_t x = r->x;

    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->x = x;

    return x * 0x2545F4914F6CDD1DULL;
}

static void fill_unit(uint64_t seed, uint64_t unit, uint64_t gen, uint64_t* out) {
    uint64_t base = seed * 0x9E3779B97F4A7C15ULL + unit * 0xD1B54A32D192ED03ULL + gen * 0x94D049BB133111EBULL;

    for (unsigned w = 0; w < UNIT / 8; w++) {
        uint64_t x = base + w;

        x ^= x >> 30;
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
        x *= 0x94D049BB133111EBULL;
        x ^= x >> 31;
        out[w] = x;
    }
}

/* ---- globals ---- */

static HANDLE dev;
static uint64_t dev_size, nunits, nsectors, seed;
static DWORD sector_size, sector_units;
static uint32_t* gens;          // generation of each unit (the model, as of the last completed epoch)
static uint8_t* busy;           // per sector: touched by the current epoch
static volatile LONG failures;
static CRITICAL_SECTION print_lock;

typedef struct {
    uint64_t start;             // sector
    uint32_t count;             // sectors
} extent;

static extent* plan;
static volatile LONG plan_next;
static LONG plan_len;
static uint32_t cur_epoch;
static volatile LONG64 bytes_written, bytes_read, verify_reads;

static void die(const char* what) {
    printf("FATAL %s: error %lu\n", what, GetLastError());
    fflush(stdout);
    ExitProcess(2);
}

static void report(const char* fmt, ...) {
    va_list ap;

    EnterCriticalSection(&print_lock);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
    LeaveCriticalSection(&print_lock);
}

static void fail(const char* fmt, ...) {
    va_list ap;

    if (InterlockedIncrement(&failures) > 50)
        return;

    EnterCriticalSection(&print_lock);
    printf("FAIL ");
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
    LeaveCriticalSection(&print_lock);
}

static bool io(bool write, uint64_t off, void* buf, DWORD len, HANDLE ev) {
    OVERLAPPED ov;
    DWORD done = 0;
    BOOL ok;

    memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)off;
    ov.OffsetHigh = (DWORD)(off >> 32);
    ov.hEvent = ev;

    ok = write ? WriteFile(dev, buf, len, NULL, &ov) : ReadFile(dev, buf, len, NULL, &ov);
    if (!ok && GetLastError() != ERROR_IO_PENDING) {
        fail("%s at %llu (%lu bytes): error %lu\n", write ? "write" : "read", (unsigned long long)off, len, GetLastError());
        return false;
    }

    if (!GetOverlappedResult(dev, &ov, &done, TRUE) || done != len) {
        fail("%s at %llu (%lu bytes): error %lu, %lu bytes done\n", write ? "write" : "read", (unsigned long long)off, len,
             GetLastError(), done);
        return false;
    }

    return true;
}

// Compares units [first, first+n) of buf with the model; trimmed units are skipped.
static void check_units(const uint8_t* buf, uint64_t first, uint64_t n, const char* when) {
    uint64_t exp[UNIT / 8];
    int reported = 0;

    for (uint64_t i = 0; i < n; i++) {
        uint32_t g = gens[first + i];

        if (g == TRIMMED)
            continue;

        fill_unit(seed, first + i, g, exp);

        if (memcmp(buf + i * UNIT, exp, UNIT)) {
            // which generation is it, if any?
            uint64_t alt[UNIT / 8];
            long found = -1;

            for (uint32_t k = 0; k <= cur_epoch + 1 && found < 0; k++) {
                fill_unit(seed, first + i, k, alt);
                if (!memcmp(buf + i * UNIT, alt, UNIT))
                    found = (long)k;
            }

            if (reported++ < 4)
                fail("%s: unit %llu (byte %llu) has %s%ld, expected generation %u\n", when, (unsigned long long)(first + i),
                     (unsigned long long)((first + i) * UNIT), found >= 0 ? "generation " : "unknown content ", found, g);
            else
                InterlockedIncrement(&failures);
        }
    }
}

static void fill_extent(uint8_t* buf, uint64_t first_unit, uint64_t n, uint32_t gen) {
    for (uint64_t i = 0; i < n; i++)
        fill_unit(seed, first_unit + i, gen, (uint64_t*)(buf + i * UNIT));
}

/* ---- the schedule (see blk_replay() in winluks_testlib.py) ---- */

static bool range_busy(uint64_t start, uint32_t count) {
    for (uint32_t i = 0; i < count; i++)
        if (busy[start + i])
            return true;
    return false;
}

static void mark_busy(uint64_t start, uint32_t count, uint8_t v) {
    memset(busy + start, v, count);
}

// Plans epoch e: writes (into plan) and trims; busy[] marks every sector touched.
static LONG plan_epoch(uint32_t e, LONG ios, uint32_t max_sectors, LONG trims, extent* trim_out, LONG* ntrims) {
    rng_t r;
    LONG n = 0;

    rng_init(&r, seed, 1000 + e);
    memset(busy, 0, nsectors);

    for (LONG i = 0; i < ios; i++) {
        uint32_t count = 1 + (uint32_t)(rng_next(&r) % max_sectors);
        uint64_t start;

        if (count > nsectors)
            count = (uint32_t)nsectors;
        start = rng_next(&r) % (nsectors - count + 1);

        if (range_busy(start, count))
            continue;

        mark_busy(start, count, 1);
        plan[n].start = start;
        plan[n].count = count;
        n++;
    }

    *ntrims = 0;
    for (LONG i = 0; i < trims; i++) {
        uint32_t count = 1 + (uint32_t)(rng_next(&r) % (max_sectors * 4));
        uint64_t start;

        if (count > nsectors)
            count = (uint32_t)nsectors;
        start = rng_next(&r) % (nsectors - count + 1);

        if (range_busy(start, count))
            continue;

        mark_busy(start, count, 2);
        trim_out[*ntrims].start = start;
        trim_out[*ntrims].count = count;
        (*ntrims)++;
    }

    return n;
}

/* ---- worker threads ---- */

typedef struct {
    int id;
    uint8_t* buf;
    uint8_t* rbuf;
    uint32_t max_sectors;
    HANDLE ev;
    HANDLE go, done;
    bool quit;
} worker;

static DWORD WINAPI worker_main(void* ctx) {
    worker* w = ctx;
    rng_t vr;

    rng_init(&vr, GetTickCount64() ^ (uint64_t)w->id * 7919, 99);

    while (true) {
        WaitForSingleObject(w->go, INFINITE);
        if (w->quit)
            return 0;

        while (true) {
            LONG i = InterlockedIncrement(&plan_next) - 1;

            if (i >= plan_len)
                break;

            {
                extent* x = &plan[i];
                uint64_t first = x->start * sector_units, n = (uint64_t)x->count * sector_units;

                fill_extent(w->buf, first, n, cur_epoch);
                if (io(true, x->start * sector_size, w->buf, x->count * sector_size, w->ev))
                    InterlockedAdd64(&bytes_written, (LONG64)x->count * sector_size);
            }

            // read back an extent this epoch doesn't touch and check it against the model
            if (rng_next(&vr) & 1) {
                uint32_t count = 1 + (uint32_t)(rng_next(&vr) % w->max_sectors);
                uint64_t start;

                if (count > nsectors)
                    count = (uint32_t)nsectors;
                start = rng_next(&vr) % (nsectors - count + 1);

                if (!range_busy(start, count) && io(false, start * sector_size, w->rbuf, count * sector_size, w->ev)) {
                    check_units(w->rbuf, start * sector_units, (uint64_t)count * sector_units, "concurrent read");
                    InterlockedAdd64(&bytes_read, (LONG64)count * sector_size);
                    InterlockedIncrement64(&verify_reads);
                }
            }
        }

        SetEvent(w->done);
    }
}

/* ---- device ---- */

static void open_device(const wchar_t* path) {
    DISK_GEOMETRY g;
    GET_LENGTH_INFORMATION li;
    DWORD ret;

    dev = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                      FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED, NULL);
    if (dev == INVALID_HANDLE_VALUE)
        die("open device");

    // lock + dismount whatever file system is there: the device is ours alone
    if (!DeviceIoControl(dev, FSCTL_LOCK_VOLUME, NULL, 0, NULL, 0, &ret, NULL))
        die("FSCTL_LOCK_VOLUME");
    if (!DeviceIoControl(dev, FSCTL_DISMOUNT_VOLUME, NULL, 0, NULL, 0, &ret, NULL))
        die("FSCTL_DISMOUNT_VOLUME");
    DeviceIoControl(dev, FSCTL_ALLOW_EXTENDED_DASD_IO, NULL, 0, NULL, 0, &ret, NULL);

    if (!DeviceIoControl(dev, IOCTL_DISK_GET_DRIVE_GEOMETRY, NULL, 0, &g, sizeof(g), &ret, NULL))
        die("IOCTL_DISK_GET_DRIVE_GEOMETRY");
    if (!DeviceIoControl(dev, IOCTL_DISK_GET_LENGTH_INFO, NULL, 0, &li, sizeof(li), &ret, NULL))
        die("IOCTL_DISK_GET_LENGTH_INFO");

    sector_size = g.BytesPerSector;
    dev_size = (uint64_t)li.Length.QuadPart;

    if (sector_size < UNIT || sector_size % UNIT || dev_size % sector_size) {
        printf("FATAL odd geometry: %lu-byte sectors, %llu bytes\n", sector_size, (unsigned long long)dev_size);
        ExitProcess(2);
    }

    sector_units = sector_size / UNIT;
    nunits = dev_size / UNIT;
    nsectors = dev_size / sector_size;
}

static void verify_all(const char* when) {
    const DWORD chunk = 1 << 20;
    uint8_t* buf = VirtualAlloc(NULL, chunk, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    LONG before = failures;

    if (!buf || !ev)
        die("alloc");

    for (uint64_t off = 0; off < dev_size; off += chunk) {
        DWORD len = dev_size - off < chunk ? (DWORD)(dev_size - off) : chunk;

        if (io(false, off, buf, len, ev))
            check_units(buf, off / UNIT, len / UNIT, when);
    }

    report("VERIFY %s: %s\n", when, failures == before ? "ok" : "MISMATCH");

    VirtualFree(buf, 0, MEM_RELEASE);
    CloseHandle(ev);
}

static void flush_device(void) {
    if (!FlushFileBuffers(dev))
        fail("flush: error %lu\n", GetLastError());
}

static void do_trims(extent* t, LONG n) {
    for (LONG i = 0; i < n; i++) {
        struct {
            DEVICE_MANAGE_DATA_SET_ATTRIBUTES a;
            DEVICE_DATA_SET_RANGE r;
        } in;
        DWORD ret;

        memset(&in, 0, sizeof(in));
        in.a.Size = sizeof(in.a);
        in.a.Action = DeviceDsmAction_Trim;
        in.a.Flags = 0;
        in.a.DataSetRangesOffset = offsetof(__typeof__(in), r);
        in.a.DataSetRangesLength = sizeof(in.r);
        in.r.StartingOffset = (LONGLONG)(t[i].start * sector_size);
        in.r.LengthInBytes = (DWORDLONG)t[i].count * sector_size;

        // trims may legitimately be refused (discards not allowed): the content is undefined either way
        DeviceIoControl(dev, IOCTL_STORAGE_MANAGE_DATA_SET_ATTRIBUTES, &in, sizeof(in), NULL, 0, &ret, NULL);

        for (uint64_t u = t[i].start * sector_units; u < (t[i].start + t[i].count) * sector_units; u++)
            gens[u] = TRIMMED;
    }
}

static void write_map(const wchar_t* path) {
    FILE* f = _wfopen(path, L"wb");
    uint64_t start = 0;

    if (!f)
        die("open map");

    for (uint64_t u = 1; u <= nunits; u++) {
        if (u == nunits || gens[u] != gens[start]) {
            fprintf(f, "%llu %llu %u\n", (unsigned long long)start, (unsigned long long)(u - start), gens[start]);
            start = u;
        }
    }

    if (fflush(f) || fclose(f))
        die("write map");
}

static void read_map(const wchar_t* path) {
    FILE* f = _wfopen(path, L"rb");
    unsigned long long s, c;
    unsigned g;
    uint64_t total = 0;

    if (!f)
        die("open map");

    while (fscanf(f, "%llu %llu %u", &s, &c, &g) == 3) {
        if (s != total || s + c > nunits) {
            printf("FATAL bad map line %llu %llu %u\n", s, c, g);
            ExitProcess(2);
        }
        for (uint64_t u = s; u < s + c; u++)
            gens[u] = g;
        total += c;
    }

    fclose(f);

    if (total != nunits) {
        printf("FATAL map covers %llu of %llu units\n", (unsigned long long)total, (unsigned long long)nunits);
        ExitProcess(2);
    }
}

static HANDLE open_acklog(const wchar_t* path) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_FLAG_WRITE_THROUGH, NULL);

    if (h == INVALID_HANDLE_VALUE)
        die("open acklog");

    return h;
}

static void ack(HANDLE h, uint32_t e) {
    char line[32];
    DWORD len = (DWORD)sprintf(line, "E %u\r\n", e), done;

    if (!WriteFile(h, line, len, &done, NULL) || done != len || !FlushFileBuffers(h))
        die("write acklog");
}

static int do_run(int argc, wchar_t** argv) {
    uint32_t epochs = wcstoul(argv[3], NULL, 10), max_sectors = wcstoul(argv[6], NULL, 10);
    LONG ios = wcstol(argv[4], NULL, 10), trims = wcstol(argv[7], NULL, 10), ntrims;
    int nthreads = _wtoi(argv[5]);
    const wchar_t* acklog = argv[8];
    const wchar_t* map_out = argv[9];
    bool verify_start = false, verify_end = false, flush = true, fresh = false;
    worker w[MAX_THREADS];
    HANDLE th[MAX_THREADS], dones[MAX_THREADS], ackh = NULL;
    extent* trim_list;
    ULONGLONG t0 = GetTickCount64();

    for (int i = 10; i < argc; i++) {
        if (!wcscmp(argv[i], L"--verify-start"))
            verify_start = true;
        else if (!wcscmp(argv[i], L"--verify-end"))
            verify_end = true;
        else if (!wcscmp(argv[i], L"--no-flush"))
            flush = false;
        else if (!wcscmp(argv[i], L"--fresh"))
            fresh = true;
        else {
            printf("unknown flag %ls\n", argv[i]);
            return 64;
        }
    }

    if (nthreads < 1 || nthreads > MAX_THREADS || max_sectors < 1 || ios < 1) {
        printf("bad arguments\n");
        return 64;
    }

    open_device(argv[2]);

    if (max_sectors > nsectors)
        max_sectors = (uint32_t)nsectors;

    gens = calloc(nunits, sizeof(uint32_t));
    busy = calloc(nsectors, 1);
    plan = calloc(ios, sizeof(extent));
    trim_list = calloc(trims + 1, sizeof(extent));
    if (!gens || !busy || !plan || !trim_list)
        die("alloc");

    if (fresh) {
        if (verify_start) {
            printf("--fresh and --verify-start contradict each other\n");
            return 64;
        }
        for (uint64_t u = 0; u < nunits; u++)
            gens[u] = TRIMMED;
    }

    report("INFO %llu bytes, %lu-byte sectors, %d threads\n", (unsigned long long)dev_size, sector_size, nthreads);

    if (verify_start)
        verify_all("start");

    if (wcscmp(acklog, L"-"))
        ackh = open_acklog(acklog);

    for (int i = 0; i < nthreads; i++) {
        w[i].id = i;
        w[i].max_sectors = max_sectors;
        w[i].buf = VirtualAlloc(NULL, (size_t)max_sectors * sector_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        w[i].rbuf = VirtualAlloc(NULL, (size_t)max_sectors * sector_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        w[i].ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        w[i].go = CreateEventW(NULL, FALSE, FALSE, NULL);
        w[i].done = dones[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        w[i].quit = false;
        if (!w[i].buf || !w[i].rbuf || !w[i].ev || !w[i].go || !w[i].done)
            die("alloc");
        th[i] = CreateThread(NULL, 0, worker_main, &w[i], 0, NULL);
        if (!th[i])
            die("CreateThread");
    }

    for (uint32_t e = 1; e <= epochs; e++) {
        LONG failures_before = failures;

        cur_epoch = e;
        plan_len = plan_epoch(e, ios, max_sectors, trims, trim_list, &ntrims);
        plan_next = 0;

        for (int i = 0; i < nthreads; i++)
            SetEvent(w[i].go);
        WaitForMultipleObjects(nthreads, dones, TRUE, INFINITE);

        // the model moves on only after every write of the epoch has completed
        for (LONG i = 0; i < plan_len; i++)
            for (uint64_t u = plan[i].start * sector_units; u < (plan[i].start + plan[i].count) * sector_units; u++)
                gens[u] = e;

        do_trims(trim_list, ntrims);

        if (flush)
            flush_device();

        // an epoch with any error is never acknowledged, and nothing after it is attempted
        if (failures != failures_before) {
            report("EPOCH %u FAILED: stopping\n", e);
            break;
        }

        if (flush && ackh)
            ack(ackh, e);

        if (e % 10 == 0 || e == epochs)
            report("EPOCH %u done: %ld writes, %ld trims, %lld MiB written, %lld MiB verified (%lld reads), %llu s\n", e, plan_len,
                   ntrims, (long long)(bytes_written >> 20), (long long)(bytes_read >> 20), (long long)verify_reads,
                   (unsigned long long)((GetTickCount64() - t0) / 1000));
    }

    for (int i = 0; i < nthreads; i++) {
        w[i].quit = true;
        SetEvent(w[i].go);
    }
    WaitForMultipleObjects(nthreads, th, TRUE, INFINITE);

    if (verify_end)
        verify_all("end");

    if (wcscmp(map_out, L"-"))
        write_map(map_out);

    if (ackh)
        CloseHandle(ackh);

    printf("BLKTEST_%s failures=%ld\n", failures ? "BAD" : "OK", failures);
    return failures ? 1 : 0;
}

static int edge_expect(const char* what, bool write, uint64_t off, DWORD len, uint8_t* buf, HANDLE ev, bool should_work) {
    OVERLAPPED ov;
    DWORD done = 0;
    BOOL ok;

    memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)off;
    ov.OffsetHigh = (DWORD)(off >> 32);
    ov.hEvent = ev;

    ok = write ? WriteFile(dev, buf, len, NULL, &ov) : ReadFile(dev, buf, len, NULL, &ov);
    if (ok || GetLastError() == ERROR_IO_PENDING)
        ok = GetOverlappedResult(dev, &ov, &done, TRUE) && done == len;

    printf("%-40s %s (error %lu, %lu bytes)%s\n", what, ok ? "worked" : "failed", ok ? 0 : GetLastError(), done,
           (bool)ok == should_work ? "" : "  <-- WRONG");

    return (bool)ok == should_work ? 0 : 1;
}

static int do_edge(const wchar_t* path) {
    uint8_t* buf = VirtualAlloc(NULL, 1 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint8_t* save = VirtualAlloc(NULL, 1 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    uint64_t last;
    int bad = 0;

    open_device(path);
    last = dev_size - sector_size;
    printf("INFO %llu bytes, %lu-byte sectors\n", (unsigned long long)dev_size, sector_size);

    bad += edge_expect("read last sector", false, last, sector_size, save, ev, true);
    memset(buf, 0xa5, sector_size);
    bad += edge_expect("write last sector", true, last, sector_size, buf, ev, true);
    bad += edge_expect("read it back", false, last, sector_size, buf + sector_size, ev, true);
    if (memcmp(buf, buf + sector_size, sector_size)) {
        printf("last sector read back differs  <-- WRONG\n");
        bad++;
    }
    bad += edge_expect("restore last sector", true, last, sector_size, save, ev, true);
    bad += edge_expect("read at the end", false, dev_size, sector_size, buf, ev, false);
    bad += edge_expect("write at the end", true, dev_size, sector_size, buf, ev, false);
    bad += edge_expect("read across the end", false, last, 2 * sector_size, buf, ev, false);
    bad += edge_expect("write across the end", true, last, 2 * sector_size, buf, ev, false);
    bad += edge_expect("read far beyond the end", false, dev_size + (1ULL << 30), sector_size, buf, ev, false);
    if (sector_size > UNIT) {
        bad += edge_expect("read at a 512-byte offset", false, UNIT, sector_size, buf, ev, false);
        bad += edge_expect("read 512 bytes", false, 0, UNIT, buf, ev, false);
        bad += edge_expect("write 512 bytes", true, 0, UNIT, buf, ev, false);
    }
    bad += edge_expect("read 1 MiB at 0", false, 0, 1 << 20, buf, ev, true);

    printf("BLKTEST_%s failures=%d\n", bad ? "BAD" : "OK", bad);
    return bad ? 1 : 0;
}

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    InitializeCriticalSection(&print_lock);

    if (argc >= 11 && argc < 60 && !wcscmp(argv[1], L"run")) {
        // run <device> <seed> <epochs> ...: do_run gets the arguments without the seed
        wchar_t* a[64];
        int n = 0;

        seed = _wcstoui64(argv[3], NULL, 10);
        for (int i = 0; i < argc; i++)
            if (i != 3)
                a[n++] = argv[i];
        a[n] = NULL;
        return do_run(n, a);
    }

    if (argc == 5 && !wcscmp(argv[1], L"verify")) {
        seed = _wcstoui64(argv[3], NULL, 10);
        open_device(argv[2]);
        gens = calloc(nunits, sizeof(uint32_t));
        if (!gens)
            die("alloc");
        read_map(argv[4]);
        cur_epoch = 0;
        for (uint64_t u = 0; u < nunits; u++)
            if (gens[u] != TRIMMED && gens[u] > cur_epoch)
                cur_epoch = gens[u];
        verify_all("map");
        printf("BLKTEST_%s failures=%ld\n", failures ? "BAD" : "OK", failures);
        return failures ? 1 : 0;
    }

    if (argc == 3 && !wcscmp(argv[1], L"edge"))
        return do_edge(argv[2]);

    if (argc == 3 && !wcscmp(argv[1], L"info")) {
        open_device(argv[2]);
        printf("SIZE %llu SECTOR %lu\n", (unsigned long long)dev_size, sector_size);
        return 0;
    }

    printf("usage: see the comment at the top of blktest.c\n");
    return 64;
}
