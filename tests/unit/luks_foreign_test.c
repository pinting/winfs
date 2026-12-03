/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* luks_foreign_signature: real images made by mkfs/sgdisk/sfdisk/cryptsetup must be caught,
 * a copy of the container's own header must not, and random data (ciphertext) never is.
 *
 *   luks_foreign_test <sector> <uuid-hex|-> found|clean <image>...
 */

#include "luks_foreign.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long long xs = 0x9e3779b97f4a7c15ull;

static uint64_t next(void) {
    xs ^= xs << 13;
    xs ^= xs >> 7;
    xs ^= xs << 17;
    return xs;
}

int main(int argc, char** argv) {
    uint8_t uuid[16] = { 0 }, buf[LUKS_FOREIGN_PROBE_BYTES];
    unsigned sector;
    int bad = 0;

    if (argc == 2 && !strcmp(argv[1], "random")) {
        // a million random device starts at both sector sizes: ciphertext must never be refused
        for (long i = 0; i < 1000000; i++) {
            for (size_t k = 0; k < sizeof(buf); k += 8) {
                uint64_t v = next();
                memcpy(buf + k, &v, 8);
            }
            const char* w = luks_foreign_signature(buf, sizeof(buf), i & 1 ? 4096 : 512, 1ull << 34, uuid);
            if (w) {
                printf("random start %ld taken for %s\n", i, w);
                bad++;
            }
        }
        printf("random: %d false refusals in 1000000\n", bad);
        return bad ? 1 : 0;
    }

    if (argc < 5)
        return 2;
    sector = (unsigned)atoi(argv[1]);
    if (strcmp(argv[2], "-"))
        for (int i = 0; i < 16; i++)
            sscanf(argv[2] + 2 * i, "%2hhx", &uuid[i]);

    for (int a = 4; a < argc; a++) {
        FILE* f = fopen(argv[a], "rb");
        size_t n;
        long long size;
        const char* w;

        if (!f) {
            perror(argv[a]);
            return 2;
        }
        n = fread(buf, 1, sizeof(buf), f);
        fseek(f, 0, SEEK_END);
        size = ftell(f);
        fclose(f);
        w = luks_foreign_signature(buf, n, sector, (uint64_t)size, uuid);
        if (!strcmp(argv[3], "found") ? !w : !!w) {
            printf("%s: %s, expected %s  <-- WRONG\n", argv[a], w ? w : "nothing found", argv[3]);
            bad++;
        } else
            printf("%s: %s\n", argv[a], w ? w : "nothing found");
    }
    return bad ? 1 : 0;
}
