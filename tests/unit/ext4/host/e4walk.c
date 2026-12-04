// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dénes Tornyi
//
// Drives WinExt4's core on an image, for the host tests (tests/unit/ext4):
//
//   e4walk [-s SECTOR] [-v] IMAGE walk         a manifest of every file (sorted by path)
//   e4walk [-s SECTOR] [-v] IMAGE fuzz         walk and read everything, ignoring errors
//   e4walk [-s SECTOR] [-v] IMAGE lookup PATH  inode number and type, or ENOENT
//   e4walk [-s SECTOR] [-v] IMAGE cat PATH     the file's contents
//   e4walk [-s SECTOR] [-v] IMAGE statfs       volume information
//
// Manifest lines (tab-separated): path, type (f d l c b p s ?), permissions (octal),
// uid, gid, inode, size, crc32c of the contents (symlinks: ->target; devices: major,minor),
// xattrs (name=size:crc32c;...), mtime (sec.nsec), links.
//
// Every directory is read twice, once whole and once resuming after every entry, and
// every entry is looked up by name: all three must agree. Exit codes: 0 fine, 1 errors
// (walk: any error), 2 usage, 3 mount failed.

#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "e4.h"
#include "e4_crc.h"
#include "ondisk.h"
#include "os_host.h"

static struct e4_fs *fs;
static int errors;
static bool fuzz;

#define FAIL(...)                                                                                                      \
    do {                                                                                                               \
        if (!fuzz) {                                                                                                   \
            fprintf(stderr, "e4walk: " __VA_ARGS__);                                                                   \
            fputc('\n', stderr);                                                                                       \
        }                                                                                                              \
        errors++;                                                                                                      \
    } while (0)

static uint32_t crc(uint32_t c, const void *p, size_t n) { return e4_crc32c(c, p, n); }

struct line {
    char *path;
    char *text;
};
static struct line *lines;
static size_t nlines, caplines;

static void emit(const char *path, char *text) {
    if (nlines == caplines) {
        caplines = caplines ? caplines * 2 : 256;
        lines = realloc(lines, caplines * sizeof(*lines));
    }
    lines[nlines].path = strdup(path);
    lines[nlines].text = text;
    nlines++;
}

static int cmp_lines(const void *a, const void *b) { return strcmp(((const struct line *)a)->path, ((const struct line *)b)->path); }

/* ------------------------------------------------------------------------ */

struct ent {
    char name[256];
    unsigned len;
    uint32_t ino;
    unsigned type;
};

struct entlist {
    struct ent *e;
    size_t n, cap;
    uint64_t last_next;
    size_t limit; /* stop after this many in one call (0: no limit) */
    size_t got;
};

static int collect(void *ctx, const char *name, unsigned len, uint32_t ino, unsigned type, uint64_t next) {
    struct entlist *l = ctx;
    if (l->limit && l->got == l->limit)
        return 1;
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 64;
        l->e = realloc(l->e, l->cap * sizeof(*l->e));
    }
    struct ent *e = &l->e[l->n++];
    memcpy(e->name, name, len);
    e->name[len] = 0;
    e->len = len;
    e->ino = ino;
    e->type = type;
    l->last_next = next;
    l->got++;
    return 0;
}

static int cmp_ent(const void *a, const void *b) {
    const struct ent *x = a, *y = b;
    int c = memcmp(x->name, y->name, x->len < y->len ? x->len : y->len);
    return c ? c : (int)x->len - (int)y->len;
}

static char type_char(uint16_t mode) {
    switch (mode & E4_S_IFMT) {
    case E4_S_IFREG: return 'f';
    case E4_S_IFDIR: return 'd';
    case E4_S_IFLNK: return 'l';
    case E4_S_IFCHR: return 'c';
    case E4_S_IFBLK: return 'b';
    case E4_S_IFIFO: return 'p';
    case E4_S_IFSOCK: return 's';
    default: return '?';
    }
}

static unsigned ft_of_mode(uint16_t mode) {
    switch (mode & E4_S_IFMT) {
    case E4_S_IFREG: return E4_FT_REG_FILE;
    case E4_S_IFDIR: return E4_FT_DIR;
    case E4_S_IFLNK: return E4_FT_SYMLINK;
    case E4_S_IFCHR: return E4_FT_CHRDEV;
    case E4_S_IFBLK: return E4_FT_BLKDEV;
    case E4_S_IFIFO: return E4_FT_FIFO;
    case E4_S_IFSOCK: return E4_FT_SOCK;
    default: return E4_FT_UNKNOWN;
    }
}

struct xa {
    char text[4096];
    size_t len;
    struct e4_inode *in;
    char *names[512];
    int n;
};

static const char *xprefix(int index) {
    switch (index) {
    case E4_XATTR_INDEX_USER: return "user.";
    case E4_XATTR_INDEX_POSIX_ACL_ACCESS: return "system.posix_acl_access";
    case E4_XATTR_INDEX_POSIX_ACL_DEFAULT: return "system.posix_acl_default";
    case E4_XATTR_INDEX_TRUSTED: return "trusted.";
    case E4_XATTR_INDEX_SECURITY: return "security.";
    case E4_XATTR_INDEX_SYSTEM: return "system.";
    case E4_XATTR_INDEX_RICHACL: return "system.richacl";
    case E4_XATTR_INDEX_ENCRYPTION: return "encryption.";
    default: return "unknown.";
    }
}

static int xa_one(void *ctx, int index, const char *name, unsigned len, uint32_t vsize) {
    struct xa *x = ctx;
    size_t vl;
    char *buf = malloc(vsize ? vsize : 1);
    int err = e4_xattr_get(x->in, index, name, len, buf, vsize, &vl);
    if (err || vl != vsize) {
        FAIL("xattr %s%.*s of inode %u: %s", xprefix(index), (int)len, name, e4_ino(x->in), e4_strerror(err));
        free(buf);
        return 0;
    }
    /* "system.data" is the inline data, not a user-visible attribute */
    if (index == E4_XATTR_INDEX_SYSTEM && len == 4 && !memcmp(name, "data", 4)) {
        free(buf);
        return 0;
    }
    char *s;
    if (asprintf(&s, "%s%.*s=%u:%08x", xprefix(index), (int)len, name, vsize, crc(~0u, buf, vsize) ^ ~0u) > 0 && x->n < 512)
        x->names[x->n++] = s;
    free(buf);
    return 0;
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* crc32c of len zero bytes appended to crc state c (zlib's crc32_combine method: the
 * operator for one zero byte, squared up as needed) */
static uint32_t gf2_times(const uint32_t *mat, uint32_t vec) {
    uint32_t sum = 0;
    for (int i = 0; vec; vec >>= 1, i++)
        if (vec & 1)
            sum ^= mat[i];
    return sum;
}

static void gf2_square(uint32_t *sq, const uint32_t *mat) {
    for (int n = 0; n < 32; n++)
        sq[n] = gf2_times(mat, mat[n]);
}

static uint32_t crc_zeros(uint32_t c, uint64_t len) {
    uint32_t even[32], odd[32];
    if (!len)
        return c;
    odd[0] = 0x82F63B78u; /* one zero bit */
    uint32_t row = 1;
    for (int n = 1; n < 32; n++, row <<= 1)
        odd[n] = row;
    gf2_square(even, odd); /* two zero bits */
    gf2_square(odd, even); /* four */
    do {
        gf2_square(even, odd);
        if (len & 1)
            c = gf2_times(even, c);
        len >>= 1;
        if (!len)
            break;
        gf2_square(odd, even);
        if (len & 1)
            c = gf2_times(odd, c);
        len >>= 1;
    } while (len);
    return c;
}

static void file_crc(struct e4_inode *in, uint64_t size, char *out) {
    static const size_t chunks[] = {4093, 65536, 1 << 20, 512, 1000003};
    uint32_t c = ~0u;
    uint64_t off = 0;
    int k = 0;
    char *buf = malloc(1 << 21);
    e4_ilock_shared(in);
    struct e4_statfs sf;
    e4_statfs(fs, &sf);
    while (off < size) {
        /* skip big holes (zeros) without reading them */
        struct e4_map m;
        if (!(off % sf.block_size) && !e4_read_needs_core(in) &&
            e4_bmap(in, (uint32_t)(off / sf.block_size), UINT32_MAX, &m) == 0 && m.kind == E4_MAP_HOLE &&
            (uint64_t)m.len * sf.block_size >= (1 << 20)) {
            uint64_t n = (uint64_t)m.len * sf.block_size;
            if (n > size - off)
                n = size - off;
            c = crc_zeros(c, n);
            off += n;
            continue;
        }
        size_t want = chunks[k++ % 5], done;
        /* odd buffer offsets too */
        char *p = buf + (k & 1);
        int err = e4_read(in, off, p, want, &done);
        if (err) {
            FAIL("read of inode %u at %llu: %s", e4_ino(in), (unsigned long long)off, e4_strerror(err));
            break;
        }
        if (done == 0) {
            FAIL("short read of inode %u at %llu", e4_ino(in), (unsigned long long)off);
            break;
        }
        c = crc(c, p, done);
        off += done;
    }
    e4_iunlock(in);
    free(buf);
    sprintf(out, "%08x", c ^ ~0u);
}

static void walk_dir(struct e4_inode *dir, const char *path, uint32_t parent, int depth);

static void visit(struct e4_inode *parent_dir, const char *path, const struct ent *e, int depth) {
    struct e4_inode *in;
    int err = e4_iget(fs, e->ino, &in);
    if (err) {
        FAIL("%s: iget %u: %s", path, e->ino, e4_strerror(err));
        return;
    }
    struct e4_attr a;
    e4_getattr(in, &a);
    if (e->type != E4_FT_UNKNOWN && e->type != ft_of_mode(a.mode))
        FAIL("%s: entry type %u, inode type %o", path, e->type, a.mode & E4_S_IFMT);

    char content[4200] = "-";
    if (a.encrypted) {
        strcpy(content, "encrypted");
    } else if ((a.mode & E4_S_IFMT) == E4_S_IFREG) {
        file_crc(in, a.size, content);
    } else if ((a.mode & E4_S_IFMT) == E4_S_IFLNK) {
        char t[4096];
        size_t len;
        e4_ilock_shared(in);
        err = e4_readlink(in, t, sizeof(t), &len);
        e4_iunlock(in);
        if (err)
            FAIL("%s: readlink: %s", path, e4_strerror(err));
        else
            snprintf(content, sizeof(content), "->%.*s", (int)len, t);
    } else if ((a.mode & E4_S_IFMT) == E4_S_IFCHR || (a.mode & E4_S_IFMT) == E4_S_IFBLK) {
        snprintf(content, sizeof(content), "%u,%u", a.rdev_major, a.rdev_minor);
    }

    struct xa x = {.in = in};
    e4_ilock_shared(in);
    err = e4_xattr_list(in, xa_one, &x);
    e4_iunlock(in);
    if (err)
        FAIL("%s: xattr list: %s", path, e4_strerror(err));
    if (x.n)
        qsort(x.names, x.n, sizeof(char *), cmp_str);
    char xs[8192] = "";
    for (int i = 0; i < x.n; i++) {
        if (i)
            strcat(xs, ";");
        if (strlen(xs) + strlen(x.names[i]) < sizeof(xs) - 2)
            strcat(xs, x.names[i]);
        free(x.names[i]);
    }

    char *text;
    if (asprintf(&text, "%s\t%c\t%04o\t%u\t%u\t%u\t%llu\t%s\t%s\t%lld.%09u\t%u", path, type_char(a.mode), a.mode & 07777, a.uid,
             a.gid, a.ino, (unsigned long long)a.size, content, x.n ? xs : "-", (long long)a.mtime.sec, a.mtime.nsec,
             a.links) < 0)
        abort();
    emit(path, text);

    if ((a.mode & E4_S_IFMT) == E4_S_IFDIR && !a.encrypted)
        walk_dir(in, path, e4_ino(parent_dir), depth + 1);
    e4_iput(in);
}

static void walk_dir(struct e4_inode *dir, const char *path, uint32_t parent, int depth) {
    if (depth > 64) {
        FAIL("%s: too deep", path);
        return;
    }
    struct entlist all = {0}, step = {0};
    e4_ilock_shared(dir);
    int err = e4_readdir(dir, 0, collect, &all);
    if (err)
        FAIL("%s: readdir: %s", path, e4_strerror(err));
    /* again, one entry per call */
    uint64_t cookie = 0;
    for (size_t guard = 0; guard < all.n + 4 && cookie != E4_COOKIE_EOF; guard++) {
        size_t before = step.n;
        step.limit = 1;
        step.got = 0;
        err = e4_readdir(dir, cookie, collect, &step);
        if (err) {
            FAIL("%s: readdir from %llu: %s", path, (unsigned long long)cookie, e4_strerror(err));
            break;
        }
        if (step.n == before)
            break;
        cookie = step.last_next;
    }
    e4_iunlock(dir);

    if (all.n)
        qsort(all.e, all.n, sizeof(*all.e), cmp_ent);
    if (step.n)
        qsort(step.e, step.n, sizeof(*step.e), cmp_ent);
    if (all.n != step.n)
        FAIL("%s: %zu entries read at once, %zu one by one", path, all.n, step.n);
    else
        for (size_t i = 0; i < all.n; i++)
            if (cmp_ent(&all.e[i], &step.e[i]) || all.e[i].ino != step.e[i].ino)
                FAIL("%s: entry %s differs when read one by one", path, all.e[i].name);

    bool dot = false, dotdot = false;
    for (size_t i = 0; i < all.n; i++) {
        struct ent *e = &all.e[i];
        if (i && !cmp_ent(e, &all.e[i - 1]))
            FAIL("%s: duplicate entry %s", path, e->name);
        if (e->len == 1 && e->name[0] == '.') {
            dot = true;
            if (e->ino != e4_ino(dir))
                FAIL("%s: . is %u, not %u", path, e->ino, e4_ino(dir));
            continue;
        }
        if (e->len == 2 && e->name[0] == '.' && e->name[1] == '.') {
            dotdot = true;
            if (e->ino != parent)
                FAIL("%s: .. is %u, not %u", path, e->ino, parent);
            continue;
        }
        uint32_t ino;
        unsigned type;
        e4_ilock_shared(dir);
        err = e4_lookup(dir, e->name, e->len, &ino, &type);
        e4_iunlock(dir);
        if (err || ino != e->ino)
            FAIL("%s/%s: lookup gives %u (%s), readdir %u", path, e->name, err ? 0 : ino, e4_strerror(err), e->ino);
        if (depth == 0 && !strcmp(e->name, "lost+found"))
            continue;
        char sub[8192];
        snprintf(sub, sizeof(sub), "%s/%s", path, e->name);
        visit(dir, sub, e, depth);
    }
    if (!dot || !dotdot)
        FAIL("%s: missing . or ..", path);
    free(all.e);
    free(step.e);
}

static int resolve(const char *path, struct e4_inode **out) {
    struct e4_inode *cur;
    int err = e4_iget(fs, E4_ROOT_INO, &cur);
    if (err)
        return err;
    char *p = strdup(path), *save, *tok;
    for (tok = strtok_r(p, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
        uint32_t ino;
        unsigned type;
        e4_ilock_shared(cur);
        err = e4_lookup(cur, tok, strlen(tok), &ino, &type);
        e4_iunlock(cur);
        e4_iput(cur);
        if (err) {
            free(p);
            return err;
        }
        err = e4_iget(fs, ino, &cur);
        if (err) {
            free(p);
            return err;
        }
    }
    free(p);
    *out = cur;
    return 0;
}

int main(int argc, char **argv) {
    struct e4h_dev dev = {.sector = 512, .readonly = true};
    int opt;
    while ((opt = getopt(argc, argv, "s:vq")) != -1) {
        if (opt == 's')
            dev.sector = (uint32_t)atoi(optarg);
        else if (opt == 'v')
            e4h_log_level = 3;
        else if (opt == 'q')
            e4h_log_level = -1;
        else
            return 2;
    }
    if (argc - optind < 2) {
        fprintf(stderr, "usage: e4walk [-s sector] [-v] IMAGE walk|fuzz|lookup PATH|cat PATH|statfs\n");
        return 2;
    }
    const char *img = argv[optind], *cmd = argv[optind + 1];
    fuzz = !strcmp(cmd, "fuzz");
    if (fuzz)
        e4h_log_level = -1;
    dev.fd = open(img, O_RDONLY);
    if (dev.fd < 0) {
        perror(img);
        return 2;
    }
    struct stat st;
    fstat(dev.fd, &st);
    char why[128];
    struct e4_mount_opts mo = {.readonly = true};
    int err = e4_mount(&dev, (uint64_t)st.st_size, dev.sector, &mo, &fs, why, sizeof(why));
    if (err) {
        if (!fuzz)
            fprintf(stderr, "e4walk: mount: %s (%s)\n", e4_strerror(err), why);
        return fuzz ? 0 : 3;
    }

    int rc = 0;
    if (!strcmp(cmd, "walk") || fuzz) {
        struct e4_inode *root;
        err = e4_iget(fs, E4_ROOT_INO, &root);
        if (err)
            FAIL("root: %s", e4_strerror(err));
        else {
            walk_dir(root, "", E4_ROOT_INO, 0);
            e4_iput(root);
        }
        if (!fuzz) {
            if (nlines)
                qsort(lines, nlines, sizeof(*lines), cmp_lines);
            for (size_t i = 0; i < nlines; i++)
                printf("%s\n", lines[i].text + 1); /* without the leading / */
        }
        for (size_t i = 0; i < nlines; i++) {
            free(lines[i].path);
            free(lines[i].text);
        }
        free(lines);
        rc = errors && !fuzz ? 1 : 0;
    } else if (!strcmp(cmd, "lookup") && argc - optind >= 3) {
        struct e4_inode *in;
        err = resolve(argv[optind + 2], &in);
        if (err) {
            printf("%s\n", err == E4_ERR_NOENT ? "ENOENT" : e4_strerror(err));
            rc = err == E4_ERR_NOENT ? 0 : 1;
        } else {
            struct e4_attr a;
            e4_getattr(in, &a);
            printf("%u %c\n", a.ino, type_char(a.mode));
            e4_iput(in);
        }
    } else if (!strcmp(cmd, "cat") && argc - optind >= 3) {
        struct e4_inode *in;
        err = resolve(argv[optind + 2], &in);
        if (err) {
            fprintf(stderr, "e4walk: %s: %s\n", argv[optind + 2], e4_strerror(err));
            rc = 1;
        } else {
            struct e4_attr a;
            e4_getattr(in, &a);
            char *buf = malloc(1 << 20);
            for (uint64_t off = 0; off < a.size;) {
                size_t done;
                e4_ilock_shared(in);
                err = e4_read(in, off, buf, 1 << 20, &done);
                e4_iunlock(in);
                if (err || !done) {
                    rc = 1;
                    break;
                }
                fwrite(buf, 1, done, stdout);
                off += done;
            }
            free(buf);
            e4_iput(in);
        }
    } else if (!strcmp(cmd, "statfs")) {
        struct e4_statfs s;
        e4_statfs(fs, &s);
        printf("block_size %u\ncluster_size %u\nblocks %llu\nfree_blocks %llu\navail_blocks %llu\ninodes %llu\nfree_inodes %llu\n"
               "label %s\nreadonly %d\ncasefold %d\n",
               s.block_size, s.cluster_size, (unsigned long long)s.blocks, (unsigned long long)s.free_blocks,
               (unsigned long long)s.avail_blocks, (unsigned long long)s.inodes, (unsigned long long)s.free_inodes, s.label,
               s.readonly, s.casefold);
    } else {
        fprintf(stderr, "e4walk: unknown command %s\n", cmd);
        rc = 2;
    }
    e4_unmount(fs);
    close(dev.fd);
    if (e4h_corruptions && !fuzz) {
        fprintf(stderr, "e4walk: %ld corruptions reported\n", e4h_corruptions);
        if (!rc)
            rc = 1;
    }
    return rc;
}
