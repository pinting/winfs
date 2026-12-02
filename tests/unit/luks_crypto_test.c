/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Known-answer and differential tests for luks_crypto.c.
 *
 * Build (host):
 *   gcc -O2 -Wall -Wextra -o luks_crypto_test luks_crypto_test.c ../sha256.c
 * Run:
 *   ./luks_crypto_test vectors.txt
 *
 * The source file is included directly so the static S-box helpers can be
 * tested exhaustively. */

#include "luks_crypto.c"

#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>

static int failures = 0;

#define CHECK(cond, ...) do { if (!(cond)) { failures++; fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

static size_t unhex(const char* s, uint8_t* out, size_t max) {
    size_t n = 0;

    while (s[0] && s[1] && n < max) {
        unsigned int v;

        if (sscanf(s, "%2x", &v) != 1)
            break;

        out[n++] = (uint8_t)v;
        s += 2;
    }

    return n;
}

// Reference (non-constant-time) GF(2^8) S-box for exhaustive comparison
static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;

    while (b) {
        if (b & 1)
            p ^= a;

        a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
        b >>= 1;
    }

    return p;
}

static uint8_t ref_sbox(uint8_t x) {
    uint8_t inv = 0, s;
    unsigned int i;

    if (x != 0) {
        for (i = 1; i < 256; i++) {
            if (gf_mul(x, (uint8_t)i) == 1) {
                inv = (uint8_t)i;
                break;
            }
        }
    }

    s = inv;
    s ^= (uint8_t)((inv << 1) | (inv >> 7));
    s ^= (uint8_t)((inv << 2) | (inv >> 6));
    s ^= (uint8_t)((inv << 3) | (inv >> 5));
    s ^= (uint8_t)((inv << 4) | (inv >> 4));
    return s ^ 0x63;
}

static void test_sbox(void) {
    uint8_t buf[256], inv[64];
    unsigned int i, j;

    for (i = 0; i < 256; i += 64) {
        for (j = 0; j < 64; j++) {
            buf[i + j] = (uint8_t)(i + j);
        }

        sub_bytes_ct(buf + i, 64, false);
    }

    for (i = 0; i < 256; i++) {
        CHECK(buf[i] == ref_sbox((uint8_t)i), "sbox(%02x) = %02x, expected %02x", i, buf[i], ref_sbox((uint8_t)i));
    }

    // inverse
    for (i = 0; i < 256; i += 64) {
        memcpy(inv, buf + i, 64);
        sub_bytes_ct(inv, 64, true);

        for (j = 0; j < 64; j++) {
            CHECK(inv[j] == (uint8_t)(i + j), "invsbox(sbox(%02x)) = %02x", i + j, inv[j]);
        }
    }

    // partial lengths
    for (j = 1; j <= 64; j++) {
        uint8_t t[64];
        unsigned int k;

        for (k = 0; k < j; k++) {
            t[k] = (uint8_t)(k * 37 + j);
        }

        sub_bytes_ct(t, j, false);

        for (k = 0; k < j; k++) {
            CHECK(t[k] == ref_sbox((uint8_t)(k * 37 + j)), "partial sbox len %u idx %u", j, k);
        }
    }
}

static void test_fips197(bool hw) {
    static const struct {
        unsigned int keylen;
        const char* ct;
    } v[] = {
        { 16, "69c4e0d86a7b0430d8cdb78070b4c55a" },
        { 24, "dda97ca4864cdfe06eaf70a0ec0d7191" },
        { 32, "8ea2b7ca516745bfeafc49904b496089" },
    };
    unsigned int i, j;

    for (i = 0; i < 3; i++) {
        uint8_t key[32], pt[16], ct[16], out[16], back[16], erk[LUKS_AES_RK_BYTES], drk[LUKS_AES_RK_BYTES];
        unsigned int nr;

        for (j = 0; j < 32; j++) {
            key[j] = (uint8_t)j;
        }

        for (j = 0; j < 16; j++) {
            pt[j] = (uint8_t)(j * 0x11);
        }

        unhex(v[i].ct, ct, 16);

        nr = luks_aes_expand_key(erk, key, v[i].keylen);
        luks_aes_make_dec_key(drk, erk, nr);

        luks_aes_encrypt_blocks(erk, nr, pt, out, 1, hw);
        CHECK(memcmp(out, ct, 16) == 0, "FIPS-197 AES-%u encrypt (hw=%d)", v[i].keylen * 8, hw);

        luks_aes_decrypt_blocks(erk, drk, nr, ct, back, 1, hw);
        CHECK(memcmp(back, pt, 16) == 0, "FIPS-197 AES-%u decrypt (hw=%d)", v[i].keylen * 8, hw);
    }
}

// Multi-block API: compare hw and ct results for 1..9 blocks
static void test_multiblock(void) {
    uint8_t key[32], erk[LUKS_AES_RK_BYTES], drk[LUKS_AES_RK_BYTES];
    uint8_t in[16 * 9], a[16 * 9], b[16 * 9], c[16 * 9];
    unsigned int n, i, nr;

    if (!have_aesni)
        return;

    for (i = 0; i < 32; i++) {
        key[i] = (uint8_t)(i * 7 + 3);
    }

    for (i = 0; i < sizeof(in); i++) {
        in[i] = (uint8_t)(i * 13 + 1);
    }

    nr = luks_aes_expand_key(erk, key, 32);
    luks_aes_make_dec_key(drk, erk, nr);

    for (n = 1; n <= 9; n++) {
        luks_aes_encrypt_blocks(erk, nr, in, a, n, false);
        luks_aes_encrypt_blocks(erk, nr, in, b, n, true);
        CHECK(memcmp(a, b, n * 16) == 0, "multiblock encrypt n=%u", n);

        luks_aes_decrypt_blocks(erk, drk, nr, a, c, n, false);
        CHECK(memcmp(c, in, n * 16) == 0, "multiblock ct decrypt n=%u", n);

        luks_aes_decrypt_blocks(erk, drk, nr, a, c, n, true);
        CHECK(memcmp(c, in, n * 16) == 0, "multiblock hw decrypt n=%u", n);
    }
}

static int run_vectors(const char* path) {
    FILE* f = fopen(path, "r");
    char* line = NULL;
    size_t cap = 0;
    ssize_t len;
    int count = 0;

    if (!f) {
        perror(path);
        return -1;
    }

    while ((len = getline(&line, &cap, f)) > 0) {
        char mode[32], *keyh, *pth, *cth;
        unsigned int ss;
        uint64_t start_iv;
        uint8_t key[64], *pt, *ct, *buf;
        size_t keylen, ptlen, ctlen;
        uint32_t m;
        luks_crypto_ctx ctx;
        int hw;

        keyh = malloc(len);
        pth = malloc(len);
        cth = malloc(len);

        if (sscanf(line, "%31s %u %" SCNu64 " %s %s %s", mode, &ss, &start_iv, keyh, pth, cth) != 6) {
            free(keyh); free(pth); free(cth);
            continue;
        }

        keylen = unhex(keyh, key, sizeof(key));
        pt = malloc(len);
        ct = malloc(len);
        buf = malloc(len);
        ptlen = unhex(pth, pt, len);
        ctlen = unhex(cth, ct, len);

        if (!strcmp(mode, "xts"))
            m = LUKS_MODE_XTS_PLAIN64;
        else if (!strcmp(mode, "cbc-plain64"))
            m = LUKS_MODE_CBC_PLAIN64;
        else if (!strcmp(mode, "cbc-essiv"))
            m = LUKS_MODE_CBC_ESSIV_SHA256;
        else {
            fprintf(stderr, "unknown mode %s\n", mode);
            failures++;
            continue;
        }

        CHECK(ptlen == ctlen && ptlen % ss == 0, "vector length");
        CHECK(luks_crypto_init(&ctx, LUKS_CIPHER_AES, m, ss, key, (uint32_t)keylen) == LUKS_CRYPTO_OK, "init %s keylen %zu", mode, keylen);

        for (hw = 0; hw <= (have_aesni ? 1 : 0); hw++) {
            luks_crypto_encrypt_sectors(&ctx, start_iv, pt, buf, ptlen, hw);
            CHECK(memcmp(buf, ct, ctlen) == 0, "encrypt %s ss=%u iv=%" PRIu64 " keylen=%zu hw=%d", mode, ss, start_iv, keylen, hw);

            luks_crypto_decrypt_sectors(&ctx, start_iv, ct, buf, ctlen, hw);
            CHECK(memcmp(buf, pt, ptlen) == 0, "decrypt %s ss=%u iv=%" PRIu64 " keylen=%zu hw=%d", mode, ss, start_iv, keylen, hw);

            // in-place
            memcpy(buf, pt, ptlen);
            luks_crypto_encrypt_sectors(&ctx, start_iv, buf, buf, ptlen, hw);
            CHECK(memcmp(buf, ct, ctlen) == 0, "in-place encrypt %s hw=%d", mode, hw);
            luks_crypto_decrypt_sectors(&ctx, start_iv, buf, buf, ptlen, hw);
            CHECK(memcmp(buf, pt, ptlen) == 0, "in-place decrypt %s hw=%d", mode, hw);
        }

        luks_crypto_wipe(&ctx);
        free(keyh); free(pth); free(cth); free(pt); free(ct); free(buf);
        count++;
    }

    free(line);
    fclose(f);
    return count;
}

static void test_init_rejects(void) {
    luks_crypto_ctx ctx;
    uint8_t key[64] = { 0 };

    CHECK(luks_crypto_init(&ctx, 2, LUKS_MODE_XTS_PLAIN64, 512, key, 64) != 0, "bad cipher accepted");
    CHECK(luks_crypto_init(&ctx, LUKS_CIPHER_AES, 9, 512, key, 32) != 0, "bad mode accepted");
    CHECK(luks_crypto_init(&ctx, LUKS_CIPHER_AES, LUKS_MODE_XTS_PLAIN64, 256, key, 64) != 0, "bad sector size accepted");
    CHECK(luks_crypto_init(&ctx, LUKS_CIPHER_AES, LUKS_MODE_XTS_PLAIN64, 8192, key, 64) != 0, "bad sector size accepted");
    CHECK(luks_crypto_init(&ctx, LUKS_CIPHER_AES, LUKS_MODE_XTS_PLAIN64, 512, key, 16) != 0, "bad xts key accepted");
    CHECK(luks_crypto_init(&ctx, LUKS_CIPHER_AES, LUKS_MODE_CBC_PLAIN64, 512, key, 64) != 0, "bad cbc key accepted");
    CHECK(luks_crypto_init(&ctx, LUKS_CIPHER_AES, LUKS_MODE_CBC_ESSIV_SHA256, 4096, key, 32) == 0, "good essiv rejected");
    CHECK(ctx.iv_step == 8, "iv_step");
}

int main(int argc, char** argv) {
    int n = 0;

    luks_crypto_detect_cpu();
    printf("AES-NI: %s\n", have_aesni ? "yes" : "no");

    test_sbox();
    test_fips197(false);
    if (have_aesni)
        test_fips197(true);
    test_multiblock();
    test_init_rejects();

    if (argc > 1) {
        n = run_vectors(argv[1]);
        printf("%d oracle vectors checked\n", n);
        if (n <= 0)
            failures++;
    }

    if (failures) {
        printf("%d FAILURES\n", failures);
        return 1;
    }

    printf("ALL CRYPTO TESTS PASSED\n");
    return 0;
}
