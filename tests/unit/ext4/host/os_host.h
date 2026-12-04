// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dénes Tornyi
#ifndef OS_HOST_H
#define OS_HOST_H

#include <stdbool.h>
#include <stdint.h>

struct e4h_dev {
    int fd;
    const uint8_t *mem;     /* an in-memory device instead of fd (fuzzing) */
    uint64_t mem_len;
    uint32_t sector;
    bool readonly;
    uint64_t reads, writes;
};

extern int e4h_log_level;
extern long e4h_corruptions;

#endif
