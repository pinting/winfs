/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* libFuzzer targets: the input is the start of a device; libluks reads its header
 * (fuzz_header, built with -DPARSE_ONLY) and then tries to unlock it with the passphrase the
 * seed images use (fuzz_unlock).
 *
 * - LUKS2 headers carry a checksum, which random mutations would almost always break, so
 *   the fuzzer would never get past it. For inputs of even length the harness re-signs every
 *   LUKS2 binary header it finds (with the checksum algorithm the header names); inputs of
 *   odd length are left alone, so the checksum checks get fuzzed too.
 * - The device is the input followed by zeros, up to 64 MiB; reads beyond that fail.
 * - The costs a header claims (PBKDF2 iterations, Argon2 memory and passes) are capped
 *   before unlocking, so one input can't take seconds. The seed images' costs are below the
 *   caps for PBKDF2, so their unlocks still succeed and reach the digest check. */

#include "luks_user.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define DEVICE_SIZE (64ull << 20)

static const uint8_t* g_data;
static size_t g_size;

static int mem_read(void* ctx, uint64_t offset, void* buf, size_t len) {
    (void)ctx;
    if (offset > DEVICE_SIZE || len > DEVICE_SIZE - offset)
        return -1;
    memset(buf, 0, len);
    if (offset < g_size) {
        size_t n = g_size - (size_t)offset < len ? g_size - (size_t)offset : len;
        memcpy(buf, g_data + offset, n);
    }
    return 0;
}

static uint64_t be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

/* Re-signs the LUKS2 binary header at off (if one is there). */
static void resign(uint8_t* d, size_t size, size_t off) {
    char alg[33];
    uint64_t hdr_size;
    int hash;

    if (off + 4096 > size)
        return;
    if (memcmp(d + off, "LUKS\xba\xbe", 6) && memcmp(d + off, "SKUL\xba\xbe", 6))
        return;
    hdr_size = be64(d + off + 8);
    if (hdr_size < 4096 || hdr_size > size - off)
        return;
    memcpy(alg, d + off + 72, 32);
    alg[32] = 0;
    hash = luks_hash_from_name(alg);
    if (!hash)
        return;
    memset(d + off + 448, 0, 64);
    luks_hash(hash, d + off, (size_t)hdr_size, d + off + 448);
}

#ifndef PARSE_ONLY
static void cap_costs(luks_header* hdr) {
    for (int i = 0; i < hdr->num_slots; i++) {
        luks_kdf* k = &hdr->slots[i].kdf;
        if (k->iterations > 1000)
            k->iterations = 1000;
        if (k->memory > 1024)
            k->memory = 1024;
        if (k->time > 2)
            k->time = 2;
        if (k->cpus > 2)
            k->cpus = 2;
    }
    for (int i = 0; i < hdr->num_digests; i++) {
        if (hdr->digests[i].iterations > 1000)
            hdr->digests[i].iterations = 1000;
    }
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static const char pass[] = "correct horse battery staple";
    luks_header* hdr;
    uint8_t* copy = NULL;
    uint8_t key[LUKS_MAX_KEY];
    uint32_t key_len = 0;
    int slot_used = -1;
    char err[256];

    if (size % 2 == 0 && size >= 4096) {
        copy = malloc(size);
        if (!copy)
            return 0;
        memcpy(copy, data, size);
        resign(copy, size, 0);
        for (size_t off = 0x4000; off <= 0x400000; off <<= 1)
            resign(copy, size, off);
        data = copy;
    }
    g_data = data;
    g_size = size;

    hdr = calloc(1, sizeof(*hdr));
    if (hdr && luks_read_header(mem_read, NULL, size % 3 ? 0 : DEVICE_SIZE, hdr, err, sizeof(err)) == 0) {
#ifndef PARSE_ONLY
        cap_costs(hdr);
        if (luks_unlock(hdr, mem_read, NULL, (const uint8_t*)pass, sizeof(pass) - 1, -1, key, &key_len, &slot_used) == 0) {
            if (key_len == 0 || key_len > LUKS_MAX_KEY || luks_verify_key(hdr, key, key_len) != 0)
                abort(); /* an unlock that succeeded must give a key the header accepts */
        }
#endif
    }
    free(hdr);
    free(copy);
    return 0;
}
