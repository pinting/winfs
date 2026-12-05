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
//   e4walk -w [-s SECTOR] [-v] IMAGE run SCRIPT|-   changes from a script (read-write mount)
//
// Script lines: mkdir P MODE, create P MODE, write P OFF LEN SEED, trunc P SIZE,
// falloc P OFF LEN MODE, symlink P TARGET, mknod P c|b|p|s MAJOR MINOR, link OLD NEW,
// unlink P, rename OLD NEW [noreplace], setxattr P NAME LEN SEED, rmxattr P NAME,
// chmod P MODE, chown P UID GID, utime P SEC NSEC, hold P, release P, commit, crash,
// chproj P ID; mksym P TARGET (an empty file becomes a symlink); label TEXT; "expect ERR" before a line makes it pass only if it fails with ERR (E4_ERR_*
// without the prefix); "try " in front of a line prints "try LINE RESULT" and goes on. Written data at file offset o is byte (o & 3) of
// ((o >> 2) * 2654435761 ^ SEED * 40503) (little-endian).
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

/* ------------------------------------------------------------------------
 * Scripts (read-write)
 * ------------------------------------------------------------------------ */

static uint8_t pat(uint32_t seed, uint64_t o) {
    uint32_t v = (uint32_t)(o >> 2) * 2654435761u ^ seed * 40503u;
    return (uint8_t)(v >> (8 * (o & 3)));
}

static const struct {
    const char *name;
    int err;
} errnames[] = {
    {"IO", E4_ERR_IO}, {"CORRUPT", E4_ERR_CORRUPT}, {"NOENT", E4_ERR_NOENT}, {"NOTDIR", E4_ERR_NOTDIR},
    {"ISDIR", E4_ERR_ISDIR}, {"EXIST", E4_ERR_EXIST}, {"NOSPC", E4_ERR_NOSPC}, {"ROFS", E4_ERR_ROFS},
    {"NOTEMPTY", E4_ERR_NOTEMPTY}, {"INVAL", E4_ERR_INVAL}, {"NAMETOOLONG", E4_ERR_NAMETOOLONG},
    {"FBIG", E4_ERR_FBIG}, {"PERM", E4_ERR_PERM}, {"UNSUPP", E4_ERR_UNSUPP}, {"RANGE", E4_ERR_RANGE},
    {"NODATA", E4_ERR_NODATA}, {"MLINK", E4_ERR_MLINK}, {"ACCESS", E4_ERR_ACCESS}, {"BUSY", E4_ERR_BUSY},
    {"DQUOT", E4_ERR_DQUOT}, {"LOOP", E4_ERR_LOOP},
};

static const char *errname(int err) {
    for (size_t i = 0; i < sizeof(errnames) / sizeof(errnames[0]); i++)
        if (errnames[i].err == err)
            return errnames[i].name;
    return err ? "?" : "OK";
}

/* the parent directory of path and the last component */
static int split(const char *path, struct e4_inode **dir, const char **name) {
    static char buf[4096];
    snprintf(buf, sizeof(buf), "%s", path);
    char *slash = strrchr(buf, '/');
    if (!slash) {
        *name = path;
        return e4_iget(fs, E4_ROOT_INO, dir);
    }
    *slash = 0;
    *name = path + (slash - buf) + 1;
    return buf[0] ? resolve(buf, dir) : e4_iget(fs, E4_ROOT_INO, dir);
}

static int xindex(const char *full, const char **name) {
    static const struct {
        const char *p;
        int i;
    } px[] = {{"user.", E4_XATTR_INDEX_USER}, {"trusted.", E4_XATTR_INDEX_TRUSTED},
              {"security.", E4_XATTR_INDEX_SECURITY}, {"system.", E4_XATTR_INDEX_SYSTEM}};
    for (size_t i = 0; i < 4; i++)
        if (!strncmp(full, px[i].p, strlen(px[i].p))) {
            *name = full + strlen(px[i].p);
            return px[i].i;
        }
    *name = full;
    return E4_XATTR_INDEX_USER;
}

struct held {
    char path[4096];
    struct e4_inode *in;
};
static struct held held[64];

static int op_create(const char *path, uint16_t mode, const char *target, uint32_t maj, uint32_t min) {
    struct e4_inode *dir, *in;
    const char *name;
    int err = split(path, &dir, &name);
    if (err)
        return err;
    struct e4_create_args a = {mode, 1000, 1000, maj, min, target, target ? (unsigned)strlen(target) : 0};
    e4_ilock_excl(dir);
    err = e4_create(dir, name, strlen(name), &a, &in);
    e4_iunlock(dir);
    e4_iput(dir);
    if (!err)
        e4_iput(in);
    return err;
}

static int op_write(const char *path, uint64_t off, uint64_t len, uint32_t seed) {
    struct e4_inode *in;
    int err = resolve(path, &in);
    if (err)
        return err;
    size_t chunk = 1 << 20;
    uint8_t *buf = malloc(chunk + 1);
    e4_ilock_excl(in);
    while (len && !err) {
        size_t n = len < chunk ? (size_t)len : chunk, done;
        /* odd buffer alignment on purpose: the core must cope */
        uint8_t *p = buf + ((off & 1) ? 1 : 0);
        for (size_t i = 0; i < n; i++)
            p[i] = pat(seed, off + i);
        err = e4_write(in, off, p, n, &done);
        /* a short write (a limit reached partway): the rest reports why */
        while (!err && done && done < n) {
            size_t more = 0;
            err = e4_write(in, off + done, p + done, n - done, &more);
            if (!err && !more)
                break;
            done += more;
        }
        if (!err && done != n)
            err = E4_ERR_IO;
        off += n;
        len -= n;
    }
    e4_iunlock(in);
    free(buf);
    e4_iput(in);
    return err;
}

static int run_line(char *line) {
    char *v[8] = {0};
    int n = 0;
    for (char *t = strtok(line, " \t\r\n"); t && n < 8; t = strtok(NULL, " \t\r\n"))
        v[n++] = t;
    if (!n || v[0][0] == '#')
        return 0;
    const char *op = v[0];
    struct e4_inode *in = NULL, *dir = NULL, *dir2 = NULL, *victim = NULL;
    const char *name, *name2;
    int err = 0;
#define NEED(k)                                                                                                        \
    do {                                                                                                               \
        if (n < (k) + 1) {                                                                                             \
            fprintf(stderr, "e4walk: %s needs %d arguments\n", op, k);                                                 \
            return E4_ERR_INVAL;                                                                                       \
        }                                                                                                              \
    } while (0)
    if (!strcmp(op, "mkdir")) {
        NEED(2);
        err = op_create(v[1], E4_S_IFDIR | (uint16_t)strtoul(v[2], NULL, 8), NULL, 0, 0);
    } else if (!strcmp(op, "create")) {
        NEED(2);
        err = op_create(v[1], E4_S_IFREG | (uint16_t)strtoul(v[2], NULL, 8), NULL, 0, 0);
    } else if (!strcmp(op, "symlink")) {
        NEED(2);
        err = op_create(v[1], E4_S_IFLNK | 0777, v[2], 0, 0);
    } else if (!strcmp(op, "mknod")) {
        NEED(4);
        uint16_t t = v[2][0] == 'c' ? E4_S_IFCHR : v[2][0] == 'b' ? E4_S_IFBLK : v[2][0] == 'p' ? E4_S_IFIFO : E4_S_IFSOCK;
        err = op_create(v[1], t | 0644, NULL, (uint32_t)atoi(v[3]), (uint32_t)atoi(v[4]));
    } else if (!strcmp(op, "write")) {
        NEED(4);
        err = op_write(v[1], strtoull(v[2], NULL, 0), strtoull(v[3], NULL, 0), (uint32_t)strtoul(v[4], NULL, 0));
    } else if (!strcmp(op, "trunc") || !strcmp(op, "falloc")) {
        NEED(!strcmp(op, "trunc") ? 2 : 4);
        err = resolve(v[1], &in);
        if (!err) {
            e4_ilock_excl(in);
            if (!strcmp(op, "trunc"))
                err = e4_truncate(in, strtoull(v[2], NULL, 0));
            else
                err = e4_fallocate(in, strtoull(v[2], NULL, 0), strtoull(v[3], NULL, 0), (unsigned)atoi(v[4]));
            e4_iunlock(in);
        }
    } else if (!strcmp(op, "link")) {
        NEED(2);
        err = resolve(v[1], &in);
        if (!err)
            err = split(v[2], &dir, &name);
        if (!err) {
            e4_ilock_excl(dir);
            e4_ilock_excl(in);
            err = e4_link(dir, name, strlen(name), in);
            e4_iunlock(in);
            e4_iunlock(dir);
        }
    } else if (!strcmp(op, "unlink")) {
        NEED(1);
        err = split(v[1], &dir, &name);
        if (!err)
            err = resolve(v[1], &in);
        if (!err) {
            e4_ilock_excl(dir);
            e4_ilock_excl(in);
            err = e4_unlink(dir, name, strlen(name), in);
            e4_iunlock(in);
            e4_iunlock(dir);
        }
    } else if (!strcmp(op, "rename")) {
        NEED(2);
        err = split(v[1], &dir, &name);
        if (!err)
            err = split(v[2], &dir2, &name2);
        if (!err)
            err = resolve(v[1], &in);
        if (!err) {
            int e = resolve(v[2], &victim);
            if (e && e != E4_ERR_NOENT)
                err = e;
        }
        if (!err) {
            e4_ilock_excl(dir);
            if (dir2 != dir)
                e4_ilock_excl(dir2);
            e4_ilock_excl(in);
            if (victim && victim != in)
                e4_ilock_excl(victim);
            err = e4_rename(dir, name, strlen(name), in, dir2, name2, strlen(name2), victim,
                            n > 3 && !strcmp(v[3], "noreplace") ? E4_RENAME_NOREPLACE : 0);
            if (victim && victim != in)
                e4_iunlock(victim);
            e4_iunlock(in);
            if (dir2 != dir)
                e4_iunlock(dir2);
            e4_iunlock(dir);
        }
    } else if (!strcmp(op, "setxattr") || !strcmp(op, "rmxattr")) {
        NEED(!strcmp(op, "setxattr") ? 4 : 2);
        err = resolve(v[1], &in);
        if (!err) {
            const char *xn;
            int idx = xindex(v[2], &xn);
            e4_ilock_excl(in);
            if (!strcmp(op, "setxattr")) {
                size_t len = strtoul(v[3], NULL, 0);
                uint8_t *val = malloc(len + 1);
                for (size_t i = 0; i < len; i++)
                    val[i] = pat((uint32_t)strtoul(v[4], NULL, 0), i);
                err = e4_xattr_set(in, idx, xn, strlen(xn), val, len, 0);
                free(val);
            } else
                err = e4_xattr_set(in, idx, xn, strlen(xn), NULL, 0, 0);
            e4_iunlock(in);
        }
    } else if (!strcmp(op, "chmod") || !strcmp(op, "chown") || !strcmp(op, "utime") || !strcmp(op, "chproj")) {
        NEED(!strcmp(op, "chmod") || !strcmp(op, "chproj") ? 2 : 3);
        err = resolve(v[1], &in);
        if (!err) {
            struct e4_setattr sa = {0};
            if (!strcmp(op, "chmod")) {
                sa.mask = E4_SET_MODE;
                sa.mode = (uint16_t)strtoul(v[2], NULL, 8);
            } else if (!strcmp(op, "chproj")) {
                sa.mask = E4_SET_PROJID;
                sa.projid = (uint32_t)strtoul(v[2], NULL, 0);
            } else if (!strcmp(op, "chown")) {
                sa.mask = E4_SET_UID | E4_SET_GID;
                sa.uid = (uint32_t)strtoul(v[2], NULL, 0);
                sa.gid = (uint32_t)strtoul(v[3], NULL, 0);
            } else {
                sa.mask = E4_SET_MTIME;
                sa.mtime.sec = strtoll(v[2], NULL, 0);
                sa.mtime.nsec = (uint32_t)strtoul(v[3], NULL, 0);
            }
            e4_ilock_excl(in);
            err = e4_setattr(in, &sa);
            e4_iunlock(in);
        }
    } else if (!strcmp(op, "mksym")) {
        NEED(2);
        const char *name;
        err = resolve(v[1], &in);
        if (!err)
            err = split(v[1], &dir, &name);
        if (!err) {
            e4_ilock_excl(dir);
            e4_ilock_excl(in);
            err = e4_make_symlink(dir, name, strlen(name), in, v[2], strlen(v[2]));
            e4_iunlock(in);
            e4_iunlock(dir);
        }
    } else if (!strcmp(op, "hold")) {
        NEED(1);
        err = resolve(v[1], &in);
        for (int i = 0; !err && i < 64; i++)
            if (!held[i].in) {
                snprintf(held[i].path, sizeof(held[i].path), "%s", v[1]);
                held[i].in = in;
                in = NULL;
                break;
            }
    } else if (!strcmp(op, "release")) {
        NEED(1);
        err = E4_ERR_NOENT;
        for (int i = 0; i < 64; i++)
            if (held[i].in && !strcmp(held[i].path, v[1])) {
                e4_iput(held[i].in);
                held[i].in = NULL;
                err = 0;
                break;
            }
    } else if (!strcmp(op, "commit")) {
        err = e4_commit(fs);
    } else if (!strcmp(op, "crash")) {
        _exit(0); /* power cut: nothing more reaches the disk */
    } else if (!strcmp(op, "label")) {
        err = e4_set_label(fs, n > 1 ? v[1] : "", n > 1 ? (unsigned)strlen(v[1]) : 0);
    } else {
        fprintf(stderr, "e4walk: unknown script command %s\n", op);
        return E4_ERR_INVAL;
    }
    e4_iput(in);
    e4_iput(victim);
    e4_iput(dir);
    e4_iput(dir2);
    return err;
}

static int run_script(const char *file) {
    FILE *f = strcmp(file, "-") ? fopen(file, "r") : stdin;
    if (!f) {
        perror(file);
        return 2;
    }
    char line[8192];
    int lineno = 0, rc = 0;
    const char *expect = NULL;
    /* "@ LINE" after each line done: a crash test learns how far a run got */
    bool trace = getenv("E4_TRACE_LINES") != NULL;
    if (trace)
        setvbuf(stdout, NULL, _IOLBF, 0);
    char expbuf[32];
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        if (!strncmp(line, "expect ", 7)) {
            snprintf(expbuf, sizeof(expbuf), "%.31s", line + 7);
            expbuf[strcspn(expbuf, " \t\r\n")] = 0;
            expect = expbuf;
            continue;
        }
        bool try = !strncmp(line, "try ", 4);
        char copy[8192];
        memcpy(copy, line, sizeof(copy));
        copy[strcspn(copy, "\r\n")] = 0;
        int err = run_line(try ? line + 4 : line);
        if (try) {
            printf("try %d %s\n", lineno, errname(err));
            if (trace)
                printf("@ %d\n", lineno);
            continue;
        }
        const char *got = errname(err);
        if (expect ? strcmp(expect, got) != 0 : err != 0) {
            fprintf(stderr, "e4walk: line %d (%s): %s (%s), expected %s\n", lineno, copy, got, e4_strerror(err),
                    expect ? expect : "OK");
            rc = 1;
            break;
        }
        if (trace)
            printf("@ %d\n", lineno);
        expect = NULL;
    }
    for (int i = 0; i < 64; i++)
        if (held[i].in) {
            e4_iput(held[i].in);
            held[i].in = NULL;
        }
    if (f != stdin)
        fclose(f);
    return rc;
}

int main(int argc, char **argv) {
    struct e4h_dev dev = {.sector = 512, .readonly = true};
    int opt;
    while ((opt = getopt(argc, argv, "s:vqw")) != -1) {
        if (opt == 'w')
            dev.readonly = false;
        else if (opt == 's')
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
    dev.fd = open(img, dev.readonly ? O_RDONLY : O_RDWR);
    if (dev.fd < 0) {
        perror(img);
        return 2;
    }
    struct stat st;
    fstat(dev.fd, &st);
    char why[128];
    struct e4_mount_opts mo = {.readonly = dev.readonly};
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
    } else if (!strcmp(cmd, "run") && argc - optind >= 3) {
        if (e4_readonly(fs)) {
            fprintf(stderr, "e4walk: mounted read-only: %s\n", why);
            rc = 3;
        } else
            rc = run_script(argv[optind + 2]);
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
    err = e4_unmount(fs);
    if (err && !fuzz) {
        fprintf(stderr, "e4walk: unmount: %s\n", e4_strerror(err));
        if (!rc)
            rc = 1;
    }
    close(dev.fd);
    if (e4h_corruptions && !fuzz) {
        fprintf(stderr, "e4walk: %ld corruptions reported\n", e4h_corruptions);
        if (!rc)
            rc = 1;
    }
    return rc;
}
