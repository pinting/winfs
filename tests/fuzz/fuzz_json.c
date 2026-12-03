/* SPDX-License-Identifier: LGPL-2.1-or-later
 * Copyright (C) 2026 Dénes Tornyi */

/* libFuzzer target: libluks' JSON parser on arbitrary bytes, then every accessor the header
 * parser uses, on every node of whatever it accepted. */

#include "luks_user.h"

#include <stdint.h>
#include <string.h>

static void walk(const luks_json* n, unsigned depth) {
    for (; n; n = n->next) {
        int64_t i;
        uint64_t u;

        if (n->key) {
            /* look the member up again through the accessors */
            (void)luks_json_get(n, n->key);
            (void)luks_json_get_string(n, n->key);
            (void)luks_json_get_int(n, n->key, &i);
            (void)luks_json_get_u64_string(n, n->key, &u);
        }
        if (n->type == LUKS_JSON_STRING && n->str)
            (void)strlen(n->str);
        if (n->type == LUKS_JSON_OBJECT) {
            (void)luks_json_get(n, "keyslots");
            (void)luks_json_get_string(n, "type");
            (void)luks_json_get_int(n, "priority", &i);
            (void)luks_json_get_u64_string(n, "offset", &u);
        }
        if (depth < 64)
            walk(n->child, depth + 1);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    luks_json_doc doc;
    char err[128];
    const luks_json* root;

    memset(&doc, 0, sizeof(doc));
    root = luks_json_parse(&doc, (const char*)data, size, err, sizeof(err));
    if (root)
        walk(root, 0);
    else
        (void)strlen(err);
    luks_json_free(&doc);
    return 0;
}
