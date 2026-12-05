/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* File-level data integrity exerciser for the WinLUKS integration tests (runs in the Windows VM).
 *
 *   fsx fsx <file> <seed> <ops> <maxsize> <model_out>
 *       Random operations on one file through a buffered, an unbuffered (FILE_FLAG_NO_BUFFERING)
 *       and a write-through handle, memory mappings, truncation/extension and FSCTL_SET_ZERO_DATA,
 *       checked against an in-memory model after every read. Writes the model to model_out at
 *       the end (on another volume) so the file can be compared again after a remount.
 *
 *   fsx journal <dir> <acklog> <seed> <seconds>
 *       A deterministic sequence of durable operations (create+flush, in-place overwrite+flush,
 *       truncate+flush, delete+directory flush, atomic replace by rename): after each one has
 *       been made durable, "<op> <k>" is appended to acklog (write-through + flush, on another
 *       volume). After a power cut, JournalCheck() in tests/internal/pattern replays the acked operations
 *       and checks the volume holds exactly what was acknowledged.
 *
 *   fsx fill <dir> <seed>
 *       Writes 4 MiB files until the volume is full, then checks that the error was a clean
 *       "disk full" and that every file written before is intact.
 *
 *   fsx verifyfill <dir> <seed>
 *       Re-checks the files written by fill (after a remount).
 *
 *   fsx pagefile <path> <MiB>
 *       Tries to create a paging file there (NtCreatePagingFile). Prints PAGEFILE_CREATED or
 *       PAGEFILE_REFUSED <NTSTATUS>; exit 0 if refused.
 *
 *   fsx hog <MiB> <seconds>
 *       Commits and touches that much memory and holds it.
 *
 *   fsx handles <process.exe> <X:>
 *       Counts the file handles processes with that image name hold on files of drive X:.
 *       Prints "HANDLES <n>" and the paths. Needs SeDebugPrivilege (administrators).
 *
 * Exit code 0 means success; anything else is a failure, explained on stdout.
 * The content generator must stay in sync with Bytes() in tests/internal/pattern.
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <winternl.h>
#include <string.h>
#include <tlhelp32.h>

/* ---- deterministic content (xorshift64*) ---- */

typedef struct { uint64_t x; } rng_t;

static void rng_init(rng_t* r, uint64_t seed, uint64_t stream) {
    r->x = seed * 0x9E3779B97F4A7C15ULL + (stream + 1) * 0xD1B54A32D192ED03ULL;
    if (r->x == 0)
        r->x = 1;
}

static uint64_t rng_next(rng_t* r) {
    r->x ^= r->x >> 12;
    r->x ^= r->x << 25;
    r->x ^= r->x >> 27;
    return r->x * 0x2545F4914F6CDD1DULL;
}

static void gen_bytes(uint64_t seed, uint64_t stream, uint8_t* out, size_t len) {
    rng_t r;
    size_t i = 0;

    rng_init(&r, seed, stream);

    while (i < len) {
        uint64_t v = rng_next(&r);
        size_t n = len - i < 8 ? len - i : 8;
        memcpy(out + i, &v, n); /* little endian */
        i += n;
    }
}

static uint64_t gen_u64(uint64_t seed, uint64_t stream) {
    rng_t r;
    rng_init(&r, seed, stream);
    return rng_next(&r);
}

static void dump_history(void);
static uint64_t printf_ctx_off, printf_ctx_len;  /* the last write, for failure reports */

static void die(const char* what) {
    printf("FAIL %s: error %lu (last write at %llu+%llu)\n", what, GetLastError(), (unsigned long long)printf_ctx_off,
           (unsigned long long)printf_ctx_len);
    dump_history();
    fflush(stdout);
    exit(2);
}

static void write_all(HANDLE h, const uint8_t* buf, size_t len, const char* what) {
    while (len > 0) {
        DWORD n = len > (1 << 20) ? (1 << 20) : (DWORD)len, done;

        if (!WriteFile(h, buf, n, &done, NULL) || done != n)
            die(what);

        buf += n;
        len -= n;
    }
}

static void pwrite_all(HANDLE h, uint64_t off, const uint8_t* buf, size_t len, const char* what) {
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)off;

    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN))
        die(what);

    printf_ctx_off = off;
    printf_ctx_len = len;
    write_all(h, buf, len, what);
}

static size_t pread_some(HANDLE h, uint64_t off, uint8_t* buf, size_t len, const char* what) {
    LARGE_INTEGER li;
    size_t total = 0;

    li.QuadPart = (LONGLONG)off;

    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN))
        die(what);

    while (total < len) {
        DWORD n = len - total > (1 << 20) ? (1 << 20) : (DWORD)(len - total), done;

        if (!ReadFile(h, buf + total, n, &done, NULL)) {
            if (GetLastError() == ERROR_HANDLE_EOF)
                break;
            die(what);
        }

        total += done;

        if (done < n) /* end of file */
            break;
    }

    return total;
}

static void set_eof(HANDLE h, uint64_t size, const char* what) {
    FILE_END_OF_FILE_INFO eof;
    eof.EndOfFile.QuadPart = (LONGLONG)size;

    if (!SetFileInformationByHandle(h, FileEndOfFileInfo, &eof, sizeof(eof)))
        die(what);
}

static uint64_t file_size(HANDLE h) {
    LARGE_INTEGER li;

    if (!GetFileSizeEx(h, &li))
        die("GetFileSizeEx");

    return (uint64_t)li.QuadPart;
}

/* ---- fsx ---- */

#define ALIGN 4096
#define NOPS 11

static const char* opnames[NOPS] = { "write", "read", "dwrite", "dread", "wtwrite", "truncate", "mapwrite", "mapread",
                                     "flush", "reopen", "zero" };

typedef struct {
    int op;
    uint64_t off, len, size_after;
} oplog_t;

static oplog_t history[64];
static unsigned long nops_done;

static void log_op(int op, uint64_t off, uint64_t len, uint64_t size_after) {
    oplog_t* l = &history[nops_done % 64];
    l->op = op;
    l->off = off;
    l->len = len;
    l->size_after = size_after;
    nops_done++;
}

static void dump_history(void) {
    unsigned long i, start = nops_done > 64 ? nops_done - 64 : 0;

    for (i = start; i < nops_done; i++) {
        oplog_t* l = &history[i % 64];
        printf("  #%lu %-8s off=%llu len=%llu size=%llu\n", i, opnames[l->op], (unsigned long long)l->off,
               (unsigned long long)l->len, (unsigned long long)l->size_after);
    }
}

static void check(const uint8_t* model, const uint8_t* got, uint64_t off, size_t len, const char* how) {
    size_t i;

    if (!memcmp(model + off, got, len))
        return;

    for (i = 0; i < len && model[off + i] == got[i]; i++) {
    }

    printf("MISMATCH (%s) at file offset %llu (region %llu+%llu): expected %02x, got %02x\n", how,
           (unsigned long long)(off + i), (unsigned long long)off, (unsigned long long)len, model[off + i], got[i]);
    dump_history();
    fflush(stdout);
    exit(1);
}

static HANDLE hb, hd, hw;

static void open_handles(const wchar_t* path, DWORD disp) {
    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    hb = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, share, NULL, disp, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hb == INVALID_HANDLE_VALUE)
        die("open buffered");

    hd = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, share, NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, NULL);
    if (hd == INVALID_HANDLE_VALUE)
        die("open unbuffered");

    hw = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, share, NULL, OPEN_EXISTING, FILE_FLAG_WRITE_THROUGH, NULL);
    if (hw == INVALID_HANDLE_VALUE)
        die("open write-through");
}

static void close_handles(void) {
    CloseHandle(hb);
    CloseHandle(hd);
    CloseHandle(hw);
}

static int do_fsx(const wchar_t* path, uint64_t seed, unsigned long ops, uint64_t maxsize, const wchar_t* model_out) {
    uint8_t* model = calloc(1, (size_t)maxsize + ALIGN);
    uint8_t* buf = VirtualAlloc(NULL, (size_t)maxsize + 2 * ALIGN, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    uint64_t size = 0;
    bool zero_fsctl = true;
    rng_t r;
    unsigned long i;
    HANDLE mo;

    if (!model || !buf)
        die("alloc");

    maxsize &= ~(uint64_t)(ALIGN - 1);
    rng_init(&r, seed, 0xf5f5);
    open_handles(path, CREATE_ALWAYS);

    for (i = 0; i < ops; i++) {
        int op = (int)(rng_next(&r) % NOPS);
        uint64_t off, len;

        switch (op) {
            case 0: /* buffered write */
            case 4: /* write-through write */
                len = 1 + rng_next(&r) % 65536;
                off = rng_next(&r) % (maxsize - len);
                gen_bytes(seed, rng_next(&r), buf, (size_t)len);
                pwrite_all(op == 0 ? hb : hw, off, buf, (size_t)len, opnames[op]);
                memcpy(model + off, buf, (size_t)len);
                if (off + len > size)
                    size = off + len;
                break;

            case 1: /* buffered read */
            case 7: /* mapped read */
                if (size == 0)
                    continue;
                off = rng_next(&r) % size;
                len = 1 + rng_next(&r) % (size - off);
                if (op == 1) {
                    if (pread_some(hb, off, buf, (size_t)len, "read") != len) {
                        printf("SHORT READ at %llu+%llu, size %llu\n", (unsigned long long)off, (unsigned long long)len,
                               (unsigned long long)size);
                        dump_history();
                        return 1;
                    }
                    check(model, buf, off, (size_t)len, "buffered read");
                } else {
                    HANDLE m = CreateFileMappingW(hb, NULL, PAGE_READONLY, 0, 0, NULL);
                    uint8_t* v;
                    if (!m)
                        die("CreateFileMapping (read)");
                    v = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
                    if (!v)
                        die("MapViewOfFile (read)");
                    check(model, v + off, off, (size_t)len, "mapped read");
                    UnmapViewOfFile(v);
                    CloseHandle(m);
                }
                break;

            case 2: /* unbuffered write: sector aligned */
                len = ALIGN * (1 + rng_next(&r) % 16);
                off = ALIGN * (rng_next(&r) % ((maxsize - len) / ALIGN));
                gen_bytes(seed, rng_next(&r), buf, (size_t)len);
                pwrite_all(hd, off, buf, (size_t)len, "dwrite");
                memcpy(model + off, buf, (size_t)len);
                if (off + len > size)
                    size = off + len;
                break;

            case 3: /* unbuffered read */
            {
                size_t got;
                if (size == 0)
                    continue;
                off = ALIGN * (rng_next(&r) % ((size + ALIGN - 1) / ALIGN));
                len = ALIGN * (1 + rng_next(&r) % 16);
                got = pread_some(hd, off, buf, (size_t)len, "dread");
                if (got != (off + len > size ? size - off : len)) {
                    printf("UNBUFFERED READ at %llu+%llu returned %llu bytes, file size %llu\n", (unsigned long long)off,
                           (unsigned long long)len, (unsigned long long)got, (unsigned long long)size);
                    dump_history();
                    return 1;
                }
                check(model, buf, off, got, "unbuffered read");
                break;
            }

            case 5: /* truncate or extend */
                len = rng_next(&r) % maxsize;
                off = len;
                set_eof(hb, len, "truncate");
                if (len > size)
                    memset(model + size, 0, (size_t)(len - size));
                else
                    memset(model + len, 0, (size_t)(maxsize - len));
                size = len;
                break;

            case 6: /* mapped write within the file */
            {
                HANDLE m;
                uint8_t* v;
                if (size == 0)
                    continue;
                off = rng_next(&r) % size;
                len = 1 + rng_next(&r) % (size - off < 65536 ? size - off : 65536);
                gen_bytes(seed, rng_next(&r), buf, (size_t)len);
                m = CreateFileMappingW(hb, NULL, PAGE_READWRITE, 0, 0, NULL);
                if (!m)
                    die("CreateFileMapping");
                v = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0);
                if (!v)
                    die("MapViewOfFile");
                memcpy(v + off, buf, (size_t)len);
                if (rng_next(&r) & 1)
                    FlushViewOfFile(v, 0);
                UnmapViewOfFile(v);
                CloseHandle(m);
                memcpy(model + off, buf, (size_t)len);
                break;
            }

            case 8:
                if (!FlushFileBuffers(hb))
                    die("FlushFileBuffers");
                off = len = 0;
                break;

            case 9:
                close_handles();
                open_handles(path, OPEN_EXISTING);
                off = len = 0;
                break;

            case 10: /* FSCTL_SET_ZERO_DATA */
            {
                FILE_ZERO_DATA_INFORMATION z;
                DWORD ret;
                if (size == 0)
                    continue;
                off = rng_next(&r) % size;
                len = 1 + rng_next(&r) % (size - off);
                z.FileOffset.QuadPart = (LONGLONG)off;
                z.BeyondFinalZero.QuadPart = (LONGLONG)(off + len);
                memset(model + off, 0, (size_t)len);
                if (zero_fsctl && !DeviceIoControl(hb, FSCTL_SET_ZERO_DATA, &z, sizeof(z), NULL, 0, &ret, NULL)) {
                    if (GetLastError() != ERROR_INVALID_FUNCTION)
                        die("FSCTL_SET_ZERO_DATA");
                    /* not implemented by this file system (exFAT, FAT): zero by writing */
                    printf("FSCTL_SET_ZERO_DATA not supported; zeroing by writes\n");
                    zero_fsctl = false;
                }
                if (!zero_fsctl)
                    pwrite_all(hb, off, model + off, (size_t)len, "zero write");
                break;
            }
        }

        log_op(op, off, len, size);

        if (file_size(hb) != size) {
            printf("SIZE MISMATCH after %s: file %llu, model %llu\n", opnames[op], (unsigned long long)file_size(hb),
                   (unsigned long long)size);
            dump_history();
            return 1;
        }
    }

    /* full comparison, buffered and unbuffered */
    if (pread_some(hb, 0, buf, (size_t)size, "final read") != size) {
        printf("SHORT final read\n");
        return 1;
    }
    check(model, buf, 0, (size_t)size, "final buffered read");

    {
        size_t got = pread_some(hd, 0, buf, (size_t)((size + ALIGN - 1) & ~(uint64_t)(ALIGN - 1)), "final dread");
        if (got != size) {
            printf("final unbuffered read returned %llu of %llu bytes\n", (unsigned long long)got, (unsigned long long)size);
            return 1;
        }
        check(model, buf, 0, (size_t)size, "final unbuffered read");
    }

    if (!FlushFileBuffers(hb))
        die("final flush");
    close_handles();

    mo = CreateFileW(model_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (mo == INVALID_HANDLE_VALUE)
        die("create model file");
    write_all(mo, model, (size_t)size, "write model");
    CloseHandle(mo);

    printf("FSX_OK ops=%lu size=%llu\n", ops, (unsigned long long)size);
    return 0;
}

/* ---- journal ---- */

/* The schedule must match journalSchedule() in tests/internal/pattern. */
#define J_NEWFILE_STREAM(k) (1000000ULL + (k))
#define J_SIZE_STREAM(k) (2000000ULL + (k))
#define J_OVER_STREAM(k) (3000000ULL + (k))
#define J_CONFIG_STREAM(k) (4000000ULL + (k))

static uint64_t j_size(uint64_t seed, uint64_t k) {
    return 1 + gen_u64(seed, J_SIZE_STREAM(k)) % (k % 7 == 0 ? (3u << 20) : (200u << 10));
}

static HANDLE acklog;

static void ack(const char* op, uint64_t k) {
    char line[64];
    DWORD done;
    int n = snprintf(line, sizeof(line), "%s %llu\r\n", op, (unsigned long long)k);

    if (!WriteFile(acklog, line, (DWORD)n, &done, NULL) || !FlushFileBuffers(acklog))
        die("ack");
}

static void j_path(wchar_t* out, const wchar_t* dir, uint64_t k) {
    swprintf(out, MAX_PATH, L"%ls\\f%06llu.bin", dir, (unsigned long long)k);
}

static void flush_path(const wchar_t* path, bool dir) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           dir ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        die("open for flush");
    if (!FlushFileBuffers(h))
        die("FlushFileBuffers");
    CloseHandle(h);
}

static int do_journal(const wchar_t* dir, const wchar_t* acklog_path, uint64_t seed, DWORD seconds) {
    uint8_t* buf = malloc(4u << 20);
    DWORD start = GetTickCount();
    uint64_t k;
    wchar_t path[MAX_PATH], tmp[MAX_PATH], cfg[MAX_PATH];

    if (!buf)
        die("alloc");

    acklog = CreateFileW(acklog_path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_FLAG_WRITE_THROUGH, NULL);
    if (acklog == INVALID_HANDLE_VALUE)
        die("create acklog");

    CreateDirectoryW(dir, NULL);
    flush_path(dir, true);
    ack("START", seed);

    swprintf(tmp, MAX_PATH, L"%ls\\config.tmp", dir);
    swprintf(cfg, MAX_PATH, L"%ls\\config.dat", dir);

    for (k = 0; GetTickCount() - start < seconds * 1000; k++) {
        HANDLE h;
        uint64_t size = j_size(seed, k);

        /* F: new file, written in pieces, flushed */
        j_path(path, dir, k);
        gen_bytes(seed, J_NEWFILE_STREAM(k), buf, (size_t)size);
        h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE)
            die("create");
        write_all(h, buf, (size_t)(size / 3), "write part 1");
        write_all(h, buf + size / 3, (size_t)(size - size / 3), "write part 2");
        if (!FlushFileBuffers(h))
            die("flush new file");
        CloseHandle(h);
        ack("F", k);

        /* O: overwrite inside an older file, flushed */
        if (k % 3 == 2 && k >= 3) {
            uint64_t t = k - 3, tsize = j_size(seed, t), off, len;
            off = gen_u64(seed, J_OVER_STREAM(k)) % tsize;
            len = 1 + gen_u64(seed, J_OVER_STREAM(k) + 500000) % 70000;
            if (off + len > tsize)
                len = tsize - off;
            j_path(path, dir, t);
            h = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE) {
                /* deleted or truncated meanwhile: still a valid no-op as far as the schedule goes */
            } else {
                uint64_t cur = file_size(h);
                if (off < cur) {
                    if (off + len > cur)
                        len = cur - off;
                    gen_bytes(seed, J_OVER_STREAM(k) + 900000, buf, (size_t)len);
                    pwrite_all(h, off, buf, (size_t)len, "overwrite");
                    if (!FlushFileBuffers(h))
                        die("flush overwrite");
                }
                CloseHandle(h);
            }
            ack("O", k);
        }

        /* R: atomic replace of config.dat */
        if (k % 5 == 4) {
            size_t clen = (size_t)(100000 + k);
            gen_bytes(seed, J_CONFIG_STREAM(k), buf, clen);
            h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h == INVALID_HANDLE_VALUE)
                die("create config.tmp");
            write_all(h, buf, clen, "write config.tmp");
            if (!FlushFileBuffers(h))
                die("flush config.tmp");
            CloseHandle(h);
            if (!MoveFileExW(tmp, cfg, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                die("replace config.dat");
            flush_path(dir, true);
            ack("R", k);
        }

        /* T: truncate an older file to half */
        if (k % 13 == 12) {
            j_path(path, dir, k - 6);
            h = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                set_eof(h, file_size(h) / 2, "truncate");
                if (!FlushFileBuffers(h))
                    die("flush truncate");
                CloseHandle(h);
            }
            ack("T", k);
        }

        /* D: delete an older file */
        if (k % 11 == 10) {
            j_path(path, dir, k - 10);
            if (!DeleteFileW(path) && GetLastError() != ERROR_FILE_NOT_FOUND)
                die("delete");
            flush_path(dir, true);
            ack("D", k);
        }
    }

    ack("END", k);
    CloseHandle(acklog);
    printf("JOURNAL_DONE k=%llu\n", (unsigned long long)k);
    return 0;
}

/* ---- fill ---- */

#define FILL_CHUNK (4u << 20)

static int verify_fill_file(const wchar_t* path, uint64_t seed, uint64_t i, uint8_t* buf, uint8_t* exp, uint64_t expect_len) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    size_t got;

    if (h == INVALID_HANDLE_VALUE) {
        printf("MISSING fill file %llu\n", (unsigned long long)i);
        return 1;
    }

    got = pread_some(h, 0, buf, FILL_CHUNK, "read fill file");
    CloseHandle(h);

    gen_bytes(seed, 7000000 + i, exp, FILL_CHUNK);

    if (got != expect_len || memcmp(buf, exp, got)) {
        printf("CORRUPT fill file %llu (%llu bytes)\n", (unsigned long long)i, (unsigned long long)got);
        return 1;
    }

    return 0;
}

static int do_fill(const wchar_t* dir, uint64_t seed, bool verify_only) {
    uint8_t* buf = malloc(FILL_CHUNK);
    uint8_t* exp = malloc(FILL_CHUNK);
    wchar_t path[MAX_PATH];
    uint64_t i, total = 0;
    DWORD err = 0;
    int bad = 0;

    if (!buf || !exp)
        die("alloc");

    CreateDirectoryW(dir, NULL);

    if (verify_only) {
        for (i = 0;; i++) {
            swprintf(path, MAX_PATH, L"%ls\\fill%05llu.bin", dir, (unsigned long long)i);
            if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES)
                break;
            bad += verify_fill_file(path, seed, i, buf, exp, FILL_CHUNK);
        }
        printf("VERIFY files=%llu bad=%d\n", (unsigned long long)i, bad);
        return bad ? 1 : 0;
    }

    for (i = 0;; i++) {
        HANDLE h;
        DWORD done;

        swprintf(path, MAX_PATH, L"%ls\\fill%05llu.bin", dir, (unsigned long long)i);
        h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            err = GetLastError();
            break;
        }

        gen_bytes(seed, 7000000 + i, buf, FILL_CHUNK);

        if (!WriteFile(h, buf, FILL_CHUNK, &done, NULL) || done != FILL_CHUNK || !FlushFileBuffers(h)) {
            err = GetLastError();
            CloseHandle(h);
            DeleteFileW(path); /* the partial file isn't part of the verified set */
            break;
        }

        CloseHandle(h);
        total += FILL_CHUNK;

        if (i > 100000) {
            printf("volume never filled up\n");
            return 1;
        }
    }

    printf("FILLED files=%llu bytes=%llu error=%lu\n", (unsigned long long)i, (unsigned long long)total, err);

    if (err != ERROR_DISK_FULL && err != ERROR_HANDLE_DISK_FULL) {
        printf("UNEXPECTED error %lu when the volume filled up\n", err);
        bad++;
    }

    {
        uint64_t n = i, j;
        for (j = 0; j < n; j++) {
            swprintf(path, MAX_PATH, L"%ls\\fill%05llu.bin", dir, (unsigned long long)j);
            bad += verify_fill_file(path, seed, j, buf, exp, FILL_CHUNK);
        }
    }

    printf("FILL_%s\n", bad ? "BAD" : "OK");
    return bad ? 1 : 0;
}

/* ---- hog ---- */

static int do_hog(unsigned long mib, DWORD seconds) {
    size_t len = (size_t)mib << 20, i;
    uint8_t* p = VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

    if (!p) {
        printf("HOG alloc of %lu MiB failed: %lu\n", mib, GetLastError());
        return 2;
    }

    for (i = 0; i < len; i += 4096)
        p[i] = (uint8_t)i;

    printf("HOG holding %lu MiB\n", mib);
    fflush(stdout);
    Sleep(seconds * 1000);
    return 0;
}

/* ---- pagefile ---- */

typedef struct {
    USHORT Length, MaximumLength;
    PWSTR Buffer;
} ustr_t;

typedef LONG (NTAPI *nt_create_paging_file)(ustr_t*, LARGE_INTEGER*, LARGE_INTEGER*, ULONG);

static int do_pagefile(const wchar_t* path, unsigned long mib) {
    HANDLE token;
    TOKEN_PRIVILEGES tp;
    wchar_t nt[MAX_PATH + 8];
    ustr_t us;
    LARGE_INTEGER mn, mx;
    nt_create_paging_file fn = (nt_create_paging_file)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtCreatePagingFile");
    LONG st;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token))
        die("OpenProcessToken");
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(NULL, L"SeCreatePagefilePrivilege", &tp.Privileges[0].Luid) ||
        !AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL) || GetLastError() != ERROR_SUCCESS)
        die("SeCreatePagefilePrivilege");
    CloseHandle(token);

    _snwprintf(nt, MAX_PATH + 8, L"\\??\\%ls", path);
    nt[MAX_PATH + 7] = 0;
    us.Buffer = nt;
    us.Length = (USHORT)(wcslen(nt) * sizeof(wchar_t));
    us.MaximumLength = us.Length + sizeof(wchar_t);
    mn.QuadPart = (LONGLONG)mib << 20;
    mx.QuadPart = (LONGLONG)mib << 20;

    st = fn(&us, &mn, &mx, 0);
    if (st >= 0) {
        printf("PAGEFILE_CREATED\n");
        return 1;
    }

    printf("PAGEFILE_REFUSED %08lx\n", (unsigned long)st);
    return 0;
}

typedef struct {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} handle_entry_ex;

typedef struct {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    handle_entry_ex Handles[1];
} handle_info_ex;

typedef LONG (NTAPI *nt_query_system_information)(ULONG, PVOID, ULONG, PULONG);

typedef struct {
    HANDLE h;
    wchar_t path[1024];
    DWORD len;
} path_query;

// GetFinalPathNameByHandle can block on some handles (synchronous pipes): ask in a thread
static DWORD WINAPI path_thread(LPVOID p) {
    path_query* q = p;

    q->len = GetFileType(q->h) == FILE_TYPE_DISK ? GetFinalPathNameByHandleW(q->h, q->path, 1024, VOLUME_NAME_DOS) : 0;
    return 0;
}

static int do_handles(const wchar_t* image, const wchar_t* drive) {
    nt_query_system_information fn =
        (nt_query_system_information)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation");
    HANDLE token, snap, self_file;
    TOKEN_PRIVILEGES tp;
    PROCESSENTRY32W pe;
    DWORD pids[64];
    unsigned npids = 0, count = 0;
    ULONG size = 1 << 20;
    handle_info_ex* info = NULL;
    USHORT file_type = 0xffff;
    wchar_t prefix[16];
    LONG st;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token))
        die("OpenProcessToken");
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid) ||
        !AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL) || GetLastError() != ERROR_SUCCESS)
        die("SeDebugPrivilege");
    CloseHandle(token);

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    pe.dwSize = sizeof(pe);
    if (snap != INVALID_HANDLE_VALUE && Process32FirstW(snap, &pe)) {
        do {
            if (!_wcsicmp(pe.szExeFile, image) && npids < 64)
                pids[npids++] = pe.th32ProcessID;
        } while (Process32NextW(snap, &pe));
    }
    if (snap != INVALID_HANDLE_VALUE)
        CloseHandle(snap);

    // a file handle of our own tells which object type index means "File"
    self_file = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);

    while (true) {
        info = realloc(info, size);
        if (!info)
            die("out of memory");
        st = fn(64, info, size, NULL);     // SystemExtendedHandleInformation
        if (st != (LONG)0xC0000004)        // STATUS_INFO_LENGTH_MISMATCH
            break;
        size *= 2;
    }
    if (st < 0) {
        printf("NtQuerySystemInformation: %08lx\n", (unsigned long)st);
        return 1;
    }

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; i++) {
        if (info->Handles[i].UniqueProcessId == GetCurrentProcessId() && (HANDLE)info->Handles[i].HandleValue == self_file)
            file_type = info->Handles[i].ObjectTypeIndex;
    }

    _snwprintf(prefix, 16, L"\\\\?\\%lc:\\", drive[0]);
    prefix[15] = 0;

    for (unsigned p = 0; p < npids; p++) {
        HANDLE proc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pids[p]);

        if (!proc) {
            printf("can't open process %lu: %lu\n", pids[p], GetLastError());
            continue;
        }

        for (ULONG_PTR i = 0; i < info->NumberOfHandles; i++) {
            handle_entry_ex* e = &info->Handles[i];
            path_query q;
            HANDLE th;

            if (e->UniqueProcessId != pids[p] || e->ObjectTypeIndex != file_type)
                continue;
            if (!DuplicateHandle(proc, (HANDLE)e->HandleValue, GetCurrentProcess(), &q.h, 0, FALSE, DUPLICATE_SAME_ACCESS))
                continue;

            q.len = 0;
            th = CreateThread(NULL, 0, path_thread, &q, 0, NULL);
            if (th && WaitForSingleObject(th, 200) == WAIT_OBJECT_0) {
                if (q.len > 0 && q.len < 1024 && !_wcsnicmp(q.path, prefix, wcslen(prefix))) {
                    printf("%lu: %ls\n", pids[p], q.path);
                    count++;
                }
                CloseHandle(q.h);
            }   // else: leave the stuck thread (and the handle) alone
            if (th)
                CloseHandle(th);
        }

        CloseHandle(proc);
    }

    printf("HANDLES %u\n", count);
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 0);   // don't wait for a stuck query thread
    return 0;
}

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);

    if (argc == 7 && !wcscmp(argv[1], L"fsx"))
        return do_fsx(argv[2], _wcstoui64(argv[3], NULL, 10), wcstoul(argv[4], NULL, 10), _wcstoui64(argv[5], NULL, 10), argv[6]);
    if (argc == 6 && !wcscmp(argv[1], L"journal"))
        return do_journal(argv[2], argv[3], _wcstoui64(argv[4], NULL, 10), wcstoul(argv[5], NULL, 10));
    if (argc == 4 && !wcscmp(argv[1], L"fill"))
        return do_fill(argv[2], _wcstoui64(argv[3], NULL, 10), false);
    if (argc == 4 && !wcscmp(argv[1], L"verifyfill"))
        return do_fill(argv[2], _wcstoui64(argv[3], NULL, 10), true);
    if (argc == 4 && !wcscmp(argv[1], L"pagefile"))
        return do_pagefile(argv[2], wcstoul(argv[3], NULL, 10));
    if (argc == 4 && !wcscmp(argv[1], L"handles"))
        return do_handles(argv[2], argv[3]);
    if (argc == 4 && !wcscmp(argv[1], L"hog"))
        return do_hog(wcstoul(argv[2], NULL, 10), wcstoul(argv[3], NULL, 10));

    printf("usage: see the comment at the top of fsx.c\n");
    return 64;
}
