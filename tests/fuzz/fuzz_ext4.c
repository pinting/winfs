/* SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* libFuzzer target for WinExt4's core: the input is the start of a 16 MiB device (zeros
 * after it). It's mounted read-only (with journal replay into memory) and walked:
 * every directory read and every name looked up, files, symlinks and xattrs read (with
 * bounded work). For inputs of even length the superblock checksum is fixed up, so
 * mutations get past it; odd lengths fuzz the checksum check itself. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "e4.h"
#include "e4_crc.h"
#include "ondisk.h"
#include "os_host.h"

#define DEVICE_SIZE (16ull << 20)

static struct e4_fs *fs;
static int budget;

static int nop_xattr(void *ctx, int index, const char *name, unsigned len, uint32_t vsize) {
    struct e4_inode *in = ctx;
    char buf[256];
    size_t vl;
    e4_xattr_get(in, index, name, len, buf, sizeof(buf), &vl);
    return --budget > 0 ? 0 : 1;
}

struct names {
    char name[64][256];
    unsigned len[64];
    uint32_t ino[64];
    int n;
};

static int collect(void *ctx, const char *name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    struct names *n = ctx;
    if (n->n == 64 || --budget <= 0)
        return 1;
    memcpy(n->name[n->n], name, len);
    n->len[n->n] = len;
    n->ino[n->n] = ino;
    n->n++;
    return 0;
}

static void walk(uint32_t ino, int depth) {
    struct e4_inode *in;
    if (depth > 8 || budget <= 0 || e4_iget(fs, ino, &in))
        return;
    struct e4_attr a;
    e4_getattr(in, &a);
    e4_ilock_shared(in);
    e4_xattr_list(in, nop_xattr, in);
    char buf[8192];
    size_t done;
    switch (a.mode & E4_S_IFMT) {
    case E4_S_IFREG:
        e4_read(in, 0, buf, sizeof(buf), &done);
        if (a.size > sizeof(buf))
            e4_read(in, a.size - 100, buf, 100, &done);
        break;
    case E4_S_IFLNK:
        e4_readlink(in, buf, sizeof(buf), &done);
        break;
    case E4_S_IFDIR: {
        struct names *n = calloc(1, sizeof(*n));
        e4_readdir(in, 0, collect, n);
        for (int i = 0; i < n->n; i++) {
            uint32_t found;
            unsigned type;
            e4_lookup(in, n->name[i], n->len[i], &found, &type);
        }
        e4_iunlock(in);
        for (int i = 0; i < n->n; i++)
            if (!(n->len[i] <= 2 && n->name[i][0] == '.'))
                walk(n->ino[i], depth + 1);
        free(n);
        e4_iput(in);
        return;
    }
    }
    e4_iunlock(in);
    e4_iput(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2048)
        return 0;
    uint8_t *copy = malloc(size);
    memcpy(copy, data, size);
    e4_crc_init();
    if (!(size & 1)) {
        struct e4_super *sb = (struct e4_super *)(copy + 1024);
        sb->s_checksum = e4_crc32c(~0u, sb, offsetof(struct e4_super, s_checksum));
    }
    struct e4h_dev dev = {.fd = -1, .mem = copy, .mem_len = size, .sector = 512, .readonly = true};
    struct e4_mount_opts mo = {.readonly = true, .cache_mb = 2};
    e4h_log_level = -1;
    if (e4_mount(&dev, DEVICE_SIZE, 512, &mo, &fs, NULL, 0) == 0) {
        struct e4_statfs st;
        e4_statfs(fs, &st);
        budget = 2000;
        walk(E4_ROOT_INO, 0);
        e4_unmount(fs);
    }
    free(copy);
    return 0;
}
