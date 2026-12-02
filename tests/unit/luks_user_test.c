/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* Tests for libluks (src/luks_user).
 *
 * Build and run on the Linux host: see run_host_tests.sh. Known-answer tests
 * for the hashes, PBKDF2, base64 and JSON, then every image listed in the
 * manifest made by gen_luks_images.py (real cryptsetup headers). */

#include "luks_user.h"
#include "luks_crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

static int failures = 0, checks = 0;

#define CHECK(cond, ...) do { checks++; if (!(cond)) { failures++; fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } } while (0)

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

static void tohex(const uint8_t* p, size_t len, char* out) {
    size_t i;

    for (i = 0; i < len; i++) {
        sprintf(out + (i * 2), "%02x", p[i]);
    }

    out[len * 2] = 0;
}

/* ---- known answers ---- */

static void test_hashes(void) {
    static const struct {
        int id;
        const char* msg;
        const char* hex;
    } v[] = {
        { LUKS_HASH_SHA1, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d" },
        { LUKS_HASH_SHA1, "", "da39a3ee5e6b4b0d3255bfef95601890afd80709" },
        { LUKS_HASH_SHA1, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "84983e441c3bd26ebaae4aa1f95129e5e54670f1" },
        { LUKS_HASH_SHA256, "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { LUKS_HASH_SHA256, "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { LUKS_HASH_SHA256, "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
        { LUKS_HASH_SHA512, "abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
                                   "454d4423643ce80e2a9ac94fa54ca49f" },
        { LUKS_HASH_SHA512, "", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f"
                                "63b931bd47417a81a538327af927da3e" },
        { LUKS_HASH_SHA512, "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
          "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909" },
    };
    unsigned int i, j;

    for (i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint8_t out[64];
        char hex[129];

        luks_hash(v[i].id, v[i].msg, strlen(v[i].msg), out);
        tohex(out, luks_hash_len(v[i].id), hex);
        CHECK(!strcmp(hex, v[i].hex), "%s(\"%s\") = %s", luks_hash_name(v[i].id), v[i].msg, hex);
    }

    // one million 'a', fed in odd-sized pieces to exercise buffering
    {
        static const char* exp[] = { "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
                                     "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
                                     "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b" };
        static uint8_t a[1000];

        memset(a, 'a', sizeof(a));

        for (j = 0; j < 3; j++) {
            luks_hash_ctx ctx;
            uint8_t out[64];
            char hex[129];
            size_t done = 0, step = 1;

            luks_hash_init(&ctx, (int)j + 1);

            while (done < 1000000) {
                size_t n = step;

                if (n > 1000)
                    n = 1000;
                if (n > 1000000 - done)
                    n = 1000000 - done;

                luks_hash_update(&ctx, a, n);
                done += n;
                step = (step * 7 + 3) % 997 + 1;
            }

            luks_hash_final(&ctx, out);
            tohex(out, luks_hash_len((int)j + 1), hex);
            CHECK(!strcmp(hex, exp[j]), "million a %s = %s", luks_hash_name((int)j + 1), hex);
        }
    }
}

static void test_pbkdf2(void) {
    static const struct {
        int hash;
        const char* pw;
        size_t pwlen;
        const char* salt;
        size_t saltlen;
        uint32_t iter;
        const char* hex;
    } v[] = {
        // RFC 6070
        { LUKS_HASH_SHA1, "password", 8, "salt", 4, 1, "0c60c80f961f0e71f3a9b524af6012062fe037a6" },
        { LUKS_HASH_SHA1, "password", 8, "salt", 4, 4096, "4b007901b765489abead49d926f721d065a429c1" },
        { LUKS_HASH_SHA1, "passwordPASSWORDpassword", 24, "saltSALTsaltSALTsaltSALTsaltSALTsalt", 36, 4096,
          "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038" },
        { LUKS_HASH_SHA1, "pass\0word", 9, "sa\0lt", 5, 4096, "56fa6aa75548099dcc37d7f03425e0c3" },
        // RFC 7914 section 11 / common SHA-256 vectors
        { LUKS_HASH_SHA256, "passwd", 6, "salt", 4, 1,
          "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783" },
        { LUKS_HASH_SHA256, "password", 8, "salt", 4, 4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a" },
        // SHA-512
        { LUKS_HASH_SHA512, "password", 8, "salt", 4, 1,
          "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce" },
        { LUKS_HASH_SHA512, "passwordPASSWORDpassword", 24, "saltSALTsaltSALTsaltSALTsaltSALTsalt", 36, 4096,
          "8c0511f4c6e597c6ac6315d8f0362e225f3c501495ba23b868c005174dc4ee71115b59f9e60cd9532fa33e0f75aefe30225c583a186cd82bd4daea9724a3d3b8" },
    };
    unsigned int i;

    for (i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint8_t out[64];
        char hex[129];
        size_t len = strlen(v[i].hex) / 2;

        CHECK(luks_pbkdf2(v[i].hash, (const uint8_t*)v[i].pw, v[i].pwlen, (const uint8_t*)v[i].salt, v[i].saltlen,
                          v[i].iter, out, len) == LUKS_OK, "pbkdf2 failed");
        tohex(out, len, hex);
        CHECK(!strcmp(hex, v[i].hex), "pbkdf2 %s vector %u = %s", luks_hash_name(v[i].hash), i, hex);
    }
}

static void test_base64(void) {
    uint8_t out[64];
    size_t len;

    CHECK(luks_base64_decode("Zm9vYmFy", out, sizeof(out), &len) == 0 && len == 6 && !memcmp(out, "foobar", 6), "b64 foobar");
    CHECK(luks_base64_decode("Zm9vYg==", out, sizeof(out), &len) == 0 && len == 4 && !memcmp(out, "foob", 4), "b64 foob");
    CHECK(luks_base64_decode("Zm9vYmE=", out, sizeof(out), &len) == 0 && len == 5 && !memcmp(out, "fooba", 5), "b64 fooba");
    CHECK(luks_base64_decode("", out, sizeof(out), &len) == 0 && len == 0, "b64 empty");
    CHECK(luks_base64_decode("Zm9vYmF", out, sizeof(out), &len) != 0, "b64 bad length accepted");
    CHECK(luks_base64_decode("Zm=vYmFy", out, sizeof(out), &len) != 0, "b64 inner padding accepted");
    CHECK(luks_base64_decode("Zm9v====", out, sizeof(out), &len) != 0, "b64 too much padding accepted");
    CHECK(luks_base64_decode("Zm9v!mFy", out, sizeof(out), &len) != 0, "b64 bad char accepted");
    CHECK(luks_base64_decode("Zm9vYmFy", out, 5, &len) != 0, "b64 overflow accepted");
}

static void test_json(void) {
    static const char* good[] = {
        "{}", "[]", "{\"a\":1}", " { \"a\" : [1, -2, 3.5e2, true, false, null, \"x\\u00e9\\ud83d\\ude00\\n\"] } ",
        "\"str\"", "0", "-0", "{\"a\":{\"b\":{\"c\":[[[]]]}}}", "{\"k\":\"\xc3\xa9\xe2\x9c\x93\"}",
    };
    static const char* bad[] = {
        "", "{", "{\"a\"}", "{\"a\":}", "{\"a\":1,}", "[1,]", "{\"a\":1}x", "01", "1.", "-", "\"\\x\"", "\"a",
        "{\"a\":1,\"a\":2}", "\"\\u0000\"", "\"\\ud800\"", "\"\\udc00x\"", "\"\xc0\xaf\"", "\"\xed\xa0\x80\"", "\"\x01\"",
        "tru", "nul", "[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]", "{a:1}", "'x'",
    };
    unsigned int i;
    luks_json_doc doc;
    luks_json* root;
    char err[96];

    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        root = luks_json_parse(&doc, good[i], strlen(good[i]), err, sizeof(err));
        CHECK(root != NULL, "valid JSON rejected: %s (%s)", good[i], err);
        if (root)
            luks_json_free(&doc);
    }

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        root = luks_json_parse(&doc, bad[i], strlen(bad[i]), err, sizeof(err));
        CHECK(root == NULL, "invalid JSON accepted: %s", bad[i]);
        if (root)
            luks_json_free(&doc);
    }

    {
        const char* t = "{\"s\":\"12345678901234567890\",\"big\":\"18446744073709551616\",\"i\":-5,\"f\":1.5,\"u\":\"x\\u00e9\"}\0garbage";
        uint64_t u;
        int64_t v;
        const luks_json* n;

        root = luks_json_parse(&doc, t, strlen(t) + 8, err, sizeof(err));
        CHECK(root != NULL, "NUL-terminated JSON rejected: %s", err);

        if (root) {
            CHECK(luks_json_get_u64_string(root, "s", &u) && u == 12345678901234567890ULL, "u64 string");
            CHECK(!luks_json_get_u64_string(root, "big", &u), "u64 overflow accepted");
            CHECK(luks_json_get_int(root, "i", &v) && v == -5, "int");
            CHECK(!luks_json_get_int(root, "f", &v), "float as int");
            n = luks_json_get(root, "u");
            CHECK(n && !strcmp(n->str, "x\xc3\xa9"), "unicode escape");
            luks_json_free(&doc);
        }
    }
}

static void test_af(void) {
    uint8_t key[64], rnd[64 * 4000], split[64 * 4000], merged[64];
    unsigned int i;
    int h;

    for (i = 0; i < sizeof(key); i++)
        key[i] = (uint8_t)(i * 31 + 7);

    for (i = 0; i < sizeof(rnd); i++)
        rnd[i] = (uint8_t)(i * 2654435761u >> 13);

    for (h = 1; h <= 3; h++) {
        size_t ks;

        for (ks = 16; ks <= 64; ks += 8) {
            CHECK(luks_af_split(key, split, ks, 4000, h, rnd) == 0, "af split");
            CHECK(luks_af_merge(split, merged, ks, 4000, h) == 0 && !memcmp(merged, key, ks), "af roundtrip %s ks=%zu", luks_hash_name(h), ks);
        }
    }

    CHECK(luks_af_merge(split, merged, 64, 1, 2) == 0 && !memcmp(merged, split, 64), "af with 1 stripe is identity");
}

/* ---- images ---- */

typedef struct {
    FILE* f;
    uint64_t size;
} file_ctx;

static int file_read(void* ctx, uint64_t offset, void* buf, size_t len) {
    file_ctx* fc = ctx;

    if (offset > fc->size || len > fc->size - offset)
        return -1;

    if (fseeko(fc->f, (off_t)offset, SEEK_SET))
        return -1;

    return fread(buf, 1, len, fc->f) == len ? 0 : -1;
}

static const char* kv(const char* line, const char* key, char* out, size_t outlen) {
    size_t kl = strlen(key);
    const char* p = line;

    while ((p = strstr(p, key))) {
        if ((p == line || p[-1] == ' ') && p[kl] == '=') {
            size_t n = 0;

            p += kl + 1;

            while (p[n] && p[n] != ' ' && p[n] != '\n' && n + 1 < outlen) {
                out[n] = p[n];
                n++;
            }

            out[n] = 0;
            return out;
        }

        p++;
    }

    return NULL;
}

static void check_payload(file_ctx* fc, const luks_header* hdr, const uint8_t* key, uint32_t key_len, const char* ptsha, size_t ptlen,
                          const char* name) {
    luks_crypto_ctx cctx;
    uint8_t* buf = malloc(ptlen);
    uint8_t hash[32], expect[32];

    CHECK(luks_crypto_init(&cctx, hdr->cipher, hdr->mode, hdr->sector_size, key, key_len) == 0, "%s: crypto init", name);
    CHECK(file_read(fc, hdr->payload_offset, buf, ptlen) == 0, "%s: payload read", name);

    luks_crypto_decrypt_sectors(&cctx, hdr->iv_tweak, buf, buf, ptlen, luks_crypto_have_hw());
    luks_hash(LUKS_HASH_SHA256, buf, ptlen, hash);
    unhex(ptsha, expect, 32);
    CHECK(!memcmp(hash, expect, 32), "%s: decrypted payload doesn't match", name);

    luks_crypto_wipe(&cctx);
    free(buf);
}

static int run_manifest(const char* path) {
    FILE* m = fopen(path, "r");
    char line[8192];
    int count = 0;

    if (!m) {
        perror(path);
        return -1;
    }

    while (fgets(line, sizeof(line), m)) {
        char file[1024], expect[32], passhex[2048], val[1024];
        uint8_t pass[1024], key[LUKS_MAX_KEY], expkey[LUKS_MAX_KEY];
        size_t passlen;
        uint32_t key_len = 0;
        int slot = -1, slot_used = -1, ret;
        file_ctx fc;
        luks_header* hdr;
        char err[256];

        if (!kv(line, "file", file, sizeof(file)) || !kv(line, "expect", expect, sizeof(expect)))
            continue;

        if (!kv(line, "pass", passhex, sizeof(passhex)))
            passhex[0] = 0;

        passlen = unhex(passhex, pass, sizeof(pass));

        if (kv(line, "slot", val, sizeof(val)))
            slot = atoi(val);

        fc.f = fopen(file, "rb");
        CHECK(fc.f != NULL, "can't open %s", file);
        if (!fc.f)
            continue;

        fseeko(fc.f, 0, SEEK_END);
        fc.size = (uint64_t)ftello(fc.f);

        hdr = calloc(1, sizeof(luks_header));

        const char* name = strrchr(file, '/') ? strrchr(file, '/') + 1 : file;

        ret = luks_read_header(file_read, &fc, fc.size, hdr, err, sizeof(err));

        if (!strcmp(expect, "format")) {
            CHECK(ret == LUKS_ERR_FORMAT, "%s: expected format error, got %d (%s)", name, ret, err);
            goto next;
        }

        CHECK(ret == LUKS_OK, "%s: luks_read_header returned %d (%s)", name, ret, err);
        if (ret != LUKS_OK)
            goto next;

        if (!strcmp(expect, "unsupported")) {
            CHECK(hdr->unsupported[0] != 0, "%s: expected unsupported", name);
            ret = luks_unlock(hdr, file_read, &fc, pass, passlen, slot, key, &key_len, &slot_used);
            CHECK(ret == LUKS_ERR_UNSUPPORTED, "%s: unlock of unsupported volume returned %d", name, ret);
            if (hdr->unsupported[0])
                printf("  %-36s unsupported: %s\n", name, hdr->unsupported);
            goto next;
        }

        CHECK(hdr->unsupported[0] == 0, "%s: unexpectedly unsupported: %s", name, hdr->unsupported);

        if (kv(line, "version", val, sizeof(val)))
            CHECK(hdr->version == atoi(val), "%s: version %d", name, hdr->version);

        if (kv(line, "cipher", val, sizeof(val)))
            CHECK(!strcmp(hdr->cipher_spec, val), "%s: cipher %s, expected %s", name, hdr->cipher_spec, val);

        if (kv(line, "sector", val, sizeof(val)))
            CHECK(hdr->sector_size == (uint32_t)atoi(val), "%s: sector size %u", name, hdr->sector_size);

        if (kv(line, "offset", val, sizeof(val)))
            CHECK(hdr->payload_offset == strtoull(val, NULL, 10), "%s: payload offset %" PRIu64, name, hdr->payload_offset);

        if (kv(line, "ivtweak", val, sizeof(val)))
            CHECK(hdr->iv_tweak == strtoull(val, NULL, 10), "%s: iv tweak %" PRIu64, name, hdr->iv_tweak);

        if (kv(line, "label", val, sizeof(val)))
            CHECK(!strcmp(hdr->label, val), "%s: label '%s', expected '%s'", name, hdr->label, val);

        ret = luks_unlock(hdr, file_read, &fc, pass, passlen, slot, key, &key_len, &slot_used);

        if (!strcmp(expect, "nokey")) {
            CHECK(ret == LUKS_ERR_NOKEY, "%s: expected wrong-passphrase failure, got %d", name, ret);
            goto next;
        }

        CHECK(ret == LUKS_OK, "%s: unlock returned %d (%s)", name, ret, luks_strerror(ret));
        if (ret != LUKS_OK)
            goto next;

        if (kv(line, "key", val, sizeof(val))) {
            size_t kl = unhex(val, expkey, sizeof(expkey));

            CHECK(kl == key_len && !memcmp(key, expkey, kl), "%s: volume key mismatch", name);
            CHECK(luks_verify_key(hdr, key, key_len) == LUKS_OK, "%s: verify_key", name);

            expkey[0] ^= 1;
            CHECK(luks_verify_key(hdr, expkey, key_len) == LUKS_ERR_NOKEY, "%s: verify_key accepted wrong key", name);
        }

        if (kv(line, "slot_used", val, sizeof(val)))
            CHECK(slot_used == atoi(val), "%s: opened with slot %d, expected %s", name, slot_used, val);

        if (kv(line, "ptsha", val, sizeof(val))) {
            char lenv[32];

            check_payload(&fc, hdr, key, key_len, val, kv(line, "ptlen", lenv, sizeof(lenv)) ? strtoul(lenv, NULL, 10) : 65536, name);
        }

        printf("  %-36s ok (LUKS%d %s, %u-bit key, %u-byte sectors, slot %d)\n", name, hdr->version, hdr->cipher_spec,
               key_len * 8, hdr->sector_size, slot_used);

next:
        free(hdr);
        fclose(fc.f);
        count++;
    }

    fclose(m);

    return count;
}

int main(int argc, char** argv) {
    luks_crypto_detect_cpu();

    test_hashes();
    test_pbkdf2();
    test_base64();
    test_json();
    test_af();

    if (argc > 1) {
        int n = run_manifest(argv[1]);

        printf("%d image cases checked\n", n);

        if (n <= 0)
            failures++;
    }

    printf("%d checks, %d failures\n", checks, failures);

    if (failures) {
        printf("LIBLUKS TESTS FAILED\n");
        return 1;
    }

    printf("ALL LIBLUKS TESTS PASSED\n");
    return 0;
}
