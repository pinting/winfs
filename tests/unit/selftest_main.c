/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

// Host check of the driver's crypto self-test (software and AES-NI paths).
#include "luks_crypto.h"
#include <stdio.h>
#include <stdlib.h>

int main(void) {
    static uint8_t scratch[LUKS_SELFTEST_SCRATCH];
    luks_crypto_ctx ctx;
    int r;

    luks_crypto_detect_cpu();
    r = luks_crypto_selftest(false, scratch, &ctx);
    printf("selftest sw: %s (%d)\n", r ? "FAIL" : "ok", r);
    if (r)
        return 1;
    if (luks_crypto_have_hw()) {
        r = luks_crypto_selftest(true, scratch, &ctx);
        printf("selftest aes-ni: %s (%d)\n", r ? "FAIL" : "ok", r);
        if (r)
            return 1;
    } else
        printf("selftest aes-ni: no AES-NI on this CPU\n");
    return 0;
}
