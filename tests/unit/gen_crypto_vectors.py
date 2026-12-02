#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
"""Generate independent sector-cipher test vectors for luks_crypto.c using the
Python 'cryptography' package (OpenSSL) as oracle.

Output line format:
  <mode> <sector_size> <start_iv> <keyhex> <plaintexthex> <ciphertexthex>

IV convention follows dm-crypt as used by cryptsetup for LUKS1/LUKS2: the IV of
the k-th encryption sector is start_iv + k * (sector_size / 512)."""

import hashlib
import os
import random
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def iv_block(iv):
    return iv.to_bytes(8, "little") + bytes(8)


def enc_sector(mode, key, iv, data):
    if mode == "xts":
        e = Cipher(algorithms.AES(key), modes.XTS(iv_block(iv))).encryptor()
        return e.update(data) + e.finalize()
    if mode == "cbc-plain64":
        e = Cipher(algorithms.AES(key), modes.CBC(iv_block(iv))).encryptor()
        return e.update(data) + e.finalize()
    if mode == "cbc-essiv":
        salt = hashlib.sha256(key).digest()
        ie = Cipher(algorithms.AES(salt), modes.ECB()).encryptor()
        essiv = ie.update(iv_block(iv)) + ie.finalize()
        e = Cipher(algorithms.AES(key), modes.CBC(essiv)).encryptor()
        return e.update(data) + e.finalize()
    raise ValueError(mode)


def main():
    rng = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1234)
    out = sys.stdout
    cases = [("xts", 32), ("xts", 64), ("cbc-plain64", 16), ("cbc-plain64", 24), ("cbc-plain64", 32),
             ("cbc-essiv", 16), ("cbc-essiv", 24), ("cbc-essiv", 32)]
    for mode, klen in cases:
        for ss in (512, 1024, 2048, 4096):
            for start_iv in (0, 1, 8, 128, 0xFFFFFFFF, 0x100000001, 0xFFFFFFFFFFFFFFF0, rng.getrandbits(63)):
                nsec = rng.randint(1, 3)
                key = bytes(rng.getrandbits(8) for _ in range(klen))
                if mode == "xts" and key[: klen // 2] == key[klen // 2 :]:
                    continue
                pt = bytes(rng.getrandbits(8) for _ in range(ss * nsec))
                ct = b""
                for k in range(nsec):
                    iv = (start_iv + k * (ss // 512)) & 0xFFFFFFFFFFFFFFFF
                    ct += enc_sector(mode, key, iv, pt[k * ss : (k + 1) * ss])
                out.write(f"{mode} {ss} {start_iv} {key.hex()} {pt.hex()} {ct.hex()}\n")


if __name__ == "__main__":
    main()
