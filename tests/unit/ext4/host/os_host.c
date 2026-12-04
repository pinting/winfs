// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dénes Tornyi
//
// The ext4 core's OS interface for host tests: POSIX file I/O on an image, pthread
// locks. Optional fault injection: E4_FAIL_READ_AFTER=n fails reads after n of them;
// E4_CRASH_AFTER_WRITES=n cuts the power instead of the write after n (exit code 99):
// until then the device acts like a disk with a volatile write cache - writes stay
// pending until a flush, FUA writes are durable at once - and at the cut a random
// subset of the pending writes (E4_CRASH_SEED) reaches the image. E4_REPORT_WRITES
// prints the number of writes at exit.

#define _GNU_SOURCE
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "e4.h"
#include "os_host.h"

int e4h_log_level = 1;
long e4h_corruptions;
static long reads_left = -1;
static long writes_left = -1;
static long writes_done;

/* the simulated write cache */
struct pending {
    uint64_t off;
    size_t len;
    uint8_t *data;
};
static struct pending *cache;
static size_t cache_n, cache_cap;

static int raw_write(int fd, uint64_t off, const void *buf, size_t len) {
    while (len) {
        ssize_t n = pwrite(fd, buf, len, (off_t)off);
        if (n <= 0)
            return E4_ERR_IO;
        buf = (const char *)buf + n;
        off += n;
        len -= n;
    }
    return 0;
}

/* overlays the pending writes (oldest first) on what a read got from the image */
static void cache_overlay(uint64_t off, void *buf, size_t len) {
    for (size_t i = 0; i < cache_n; i++) {
        struct pending *p = &cache[i];
        uint64_t s = p->off > off ? p->off : off;
        uint64_t e = p->off + p->len < off + len ? p->off + p->len : off + len;
        if (s < e)
            memcpy((uint8_t *)buf + (s - off), p->data + (s - p->off), e - s);
    }
}

static int cache_flush(int fd) {
    for (size_t i = 0; i < cache_n; i++) {
        if (raw_write(fd, cache[i].off, cache[i].data, cache[i].len))
            return E4_ERR_IO;
        free(cache[i].data);
    }
    cache_n = 0;
    return 0;
}

static void report_writes(void) { fprintf(stderr, "writes %ld\n", writes_done); }

static void power_cut(int fd) {
    const char *e = getenv("E4_CRASH_SEED");
    unsigned seed = e ? (unsigned)atol(e) : 1;
    for (size_t i = 0; i < cache_n; i++) {
        seed = seed * 1103515245u + 12345u;
        if ((seed >> 16) & 1)
            raw_write(fd, cache[i].off, cache[i].data, cache[i].len);
    }
    if (getenv("E4_REPORT_WRITES"))
        report_writes();
    _exit(99);
}

void *e4_os_alloc(size_t size) { return malloc(size ? size : 1); }
void *e4_os_zalloc(size_t size) { return calloc(1, size ? size : 1); }
void e4_os_free(void *p) { free(p); }

struct e4_lock {
    pthread_rwlock_t rw;
};

e4_lock *e4_os_lock_new(void) {
    e4_lock *l = malloc(sizeof(*l));
    if (l)
        pthread_rwlock_init(&l->rw, NULL);
    return l;
}
void e4_os_lock_free(e4_lock *l) {
    pthread_rwlock_destroy(&l->rw);
    free(l);
}
void e4_os_lock_shared(e4_lock *l) { pthread_rwlock_rdlock(&l->rw); }
void e4_os_lock_excl(e4_lock *l) { pthread_rwlock_wrlock(&l->rw); }
bool e4_os_try_excl(e4_lock *l) { return pthread_rwlock_trywrlock(&l->rw) == 0; }
void e4_os_unlock(e4_lock *l) { pthread_rwlock_unlock(&l->rw); }

int e4_os_read(void *dev, uint64_t off, void *buf, size_t len) {
    struct e4h_dev *d = dev;
    if (off % d->sector || len % d->sector) {
        fprintf(stderr, "unaligned read %llu+%zu\n", (unsigned long long)off, len);
        abort();
    }
    if (reads_left == -1) {
        const char *e = getenv("E4_FAIL_READ_AFTER");
        reads_left = e ? atol(e) : -2;
    }
    if (reads_left >= 0 && reads_left-- == 0)
        return E4_ERR_IO;
    if (d->mem) {
        /* the input, then zeros */
        if (off < d->mem_len) {
            size_t n = (size_t)(d->mem_len - off < len ? d->mem_len - off : len);
            memcpy(buf, d->mem + off, n);
            memset((char *)buf + n, 0, len - n);
        } else
            memset(buf, 0, len);
        d->reads++;
        return 0;
    }
    void *buf0 = buf;
    uint64_t off0 = off;
    size_t len0 = len;
    while (len) {
        ssize_t n = pread(d->fd, buf, len, (off_t)off);
        if (n < 0)
            return E4_ERR_IO;
        if (n == 0) {
            memset(buf, 0, len); /* beyond the image: zeros, like a sparse file */
            break;
        }
        buf = (char *)buf + n;
        off += n;
        len -= n;
    }
    if (cache_n)
        cache_overlay(off0, buf0, len0);
    d->reads++;
    return 0;
}

int e4_os_write(void *dev, uint64_t off, const void *buf, size_t len, unsigned flags) {
    struct e4h_dev *d = dev;
    (void)flags;
    if (off % d->sector || len % d->sector) {
        fprintf(stderr, "unaligned write %llu+%zu\n", (unsigned long long)off, len);
        abort();
    }
    if (d->readonly) {
        fprintf(stderr, "write to a read-only device at %llu\n", (unsigned long long)off);
        abort();
    }
    if (writes_left == -1) {
        const char *e = getenv("E4_CRASH_AFTER_WRITES");
        writes_left = e ? atol(e) : -2;
        if (getenv("E4_REPORT_WRITES"))
            atexit(report_writes);
    }
    if (writes_left >= 0 && writes_left-- == 0)
        power_cut(d->fd); /* this write and everything after it never happen */
    writes_done++;
    d->writes++;
    if (writes_left < 0)
        return raw_write(d->fd, off, buf, len);
    if (flags & E4_IO_FUA) {
        /* durable now; older pending writes of the same sectors carry the new data */
        for (size_t i = 0; i < cache_n; i++) {
            struct pending *p = &cache[i];
            uint64_t s = p->off > off ? p->off : off;
            uint64_t e = p->off + p->len < off + len ? p->off + p->len : off + len;
            if (s < e)
                memcpy(p->data + (s - p->off), (const uint8_t *)buf + (s - off), e - s);
        }
        return raw_write(d->fd, off, buf, len);
    }
    if (cache_n == cache_cap) {
        cache_cap = cache_cap ? cache_cap * 2 : 256;
        cache = realloc(cache, cache_cap * sizeof(*cache));
        if (!cache)
            abort();
    }
    uint8_t *copy = malloc(len);
    if (!copy)
        abort();
    memcpy(copy, buf, len);
    cache[cache_n++] = (struct pending){off, len, copy};
    return 0;
}

int e4_os_flush(void *dev) {
    struct e4h_dev *d = dev;
    if (cache_n && cache_flush(d->fd))
        return E4_ERR_IO;
    return fdatasync(d->fd) ? E4_ERR_IO : 0;
}

void e4_os_now(int64_t *sec, uint32_t *nsec) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    *sec = ts.tv_sec;
    *nsec = (uint32_t)ts.tv_nsec;
}

uint64_t e4_os_ticks_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void e4_os_sleep_ms(uint32_t ms) {
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000};
    nanosleep(&ts, NULL);
}

void e4_os_log(int level, const char *fmt, ...) {
    va_list ap;
    if (level > e4h_log_level)
        return;
    va_start(ap, fmt);
    fprintf(stderr, "[%c] ", "EWID"[level & 3]);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

void e4_os_corrupt(void *dev, const char *what, uint64_t where) {
    (void)dev;
    (void)what;
    (void)where;
    __atomic_add_fetch(&e4h_corruptions, 1, __ATOMIC_RELAXED);
}
