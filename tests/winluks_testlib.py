#!/usr/bin/python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
"""Host-side helpers for the WinLUKS integration tests.

Oracle independence: container payloads are encrypted and decrypted by cryptsetup
itself (offline `reencrypt`, rootless) - never by code of ours - so a mistake shared
by the driver and a home-grown encryptor (IV units, ESSIV, sector sizes) can't hide.
File systems are made and checked by independent tools too: mkntfs/ntfscp/ntfsfix,
7-Zip (NTFS reader), mkfs.exfat/fsck.exfat, a small exFAT reader below, and Windows'
own format/chkdsk."""

import functools
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(ROOT, "vm")
QMP_SOCK = os.path.join(VM_DIR, "qmp.sock")
DIST = os.path.join(ROOT, "luks", "dist")
TOOLS = os.path.join(ROOT, "build", "guest")
WORK = os.path.join(ROOT, "build", "winluks-test")
GUEST_DIR = r"C:\winluks"
MiB = 1024 * 1024
GiB = 1024 * MiB
TiB = 1024 * GiB
_M64 = (1 << 64) - 1


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def run(cmd, inp=None, check=True, timeout=1800):
    r = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed ({r.returncode}): {r.stderr.decode(errors='replace')}"
                           f"{r.stdout.decode(errors='replace')[-2000:]}")
    return r


# ---------------------------------------------------------------------------
# Deterministic content shared with the C tools (tests/guest/*.c)
# ---------------------------------------------------------------------------

class Rng:
    """xorshift64* (as in tests/guest/fsx.c)."""

    def __init__(self, seed, stream):
        self.x = (seed * 0x9E3779B97F4A7C15 + (stream + 1) * 0xD1B54A32D192ED03) & _M64
        if self.x == 0:
            self.x = 1

    def next(self):
        x = self.x
        x ^= x >> 12
        x ^= (x << 25) & _M64
        x ^= x >> 27
        self.x = x
        return (x * 0x2545F4914F6CDD1D) & _M64


def gen_bytes(seed, stream, length):
    if length <= 0:
        return b""
    r = Rng(seed, stream)
    n = (length + 7) // 8
    return struct.pack(f"<{n}Q", *[r.next() for _ in range(n)])[:length]


def gen_u64(seed, stream):
    return Rng(seed, stream).next()


def block_pattern(seed, first_unit, gens):
    """Content of consecutive 512-byte units (tests/guest/blktest.c): word w of unit u at
    generation g is splitmix64(seed*K1 + u*K2 + g*K3 + w). gens: array of generations."""
    gens = np.asarray(gens, dtype=np.uint64)
    n = len(gens)
    with np.errstate(over="ignore"):
        u = np.arange(first_unit, first_unit + n, dtype=np.uint64)
        base = (np.uint64(seed) * np.uint64(0x9E3779B97F4A7C15) + u * np.uint64(0xD1B54A32D192ED03) +
                gens * np.uint64(0x94D049BB133111EB))
        x = base[:, None] + np.arange(64, dtype=np.uint64)[None, :]
        x ^= x >> np.uint64(30)
        x *= np.uint64(0xBF58476D1CE4E5B9)
        x ^= x >> np.uint64(27)
        x *= np.uint64(0x94D049BB133111EB)
        x ^= x >> np.uint64(31)
    return x.astype("<u8").tobytes()


def write_pattern_image(path, size, seed):
    """Fills a plaintext payload with generation-0 blocks."""
    units = size // 512
    with open(path, "wb") as f:
        step = 8192
        for u in range(0, units, step):
            k = min(step, units - u)
            f.write(block_pattern(seed, u, np.zeros(k, dtype=np.uint64)))


def check_pattern_image(path, seed, gens, offset=0):
    """Compares a decrypted payload against the generation map. Returns bad unit ranges."""
    gens = np.asarray(gens, dtype=np.uint64)
    bad = []
    with open(path, "rb") as f:
        f.seek(offset)
        step = 8192
        for u in range(0, len(gens), step):
            k = min(step, len(gens) - u)
            got = f.read(k * 512)
            exp = block_pattern(seed, u, gens[u:u + k])
            if got != exp:
                a = np.frombuffer(got.ljust(k * 512, b"\0"), dtype=np.uint8).reshape(k, 512)
                b = np.frombuffer(exp, dtype=np.uint8).reshape(k, 512)
                diff = np.nonzero((a != b).any(axis=1))[0]
                for d in diff[:20]:
                    bad.append(int(u + d))
                if len(bad) > 100:
                    break
    return bad


TRIMMED = 0xFFFFFFFF


class BlkSchedule:
    """Recomputes blktest's schedule (tests/guest/blktest.c, plan_epoch)."""

    def __init__(self, seed, size, sector, ios, max_sectors, trims):
        self.seed, self.sector, self.ios, self.trims = seed, sector, ios, trims
        self.nsectors = size // sector
        self.su = sector // 512
        self.nunits = size // 512
        self.max_sectors = min(max_sectors, self.nsectors)

    def epoch(self, e):
        """Returns (writes, trims): lists of (start_sector, count)."""
        r = Rng(self.seed, 1000 + e)
        busy = np.zeros(self.nsectors, dtype=bool)
        writes, trims = [], []
        for _ in range(self.ios):
            count = min(1 + r.next() % self.max_sectors, self.nsectors)
            start = r.next() % (self.nsectors - count + 1)
            if busy[start:start + count].any():
                continue
            busy[start:start + count] = True
            writes.append((start, count))
        for _ in range(self.trims):
            count = min(1 + r.next() % (self.max_sectors * 4), self.nsectors)
            start = r.next() % (self.nsectors - count + 1)
            if busy[start:start + count].any():
                continue
            busy[start:start + count] = True
            trims.append((start, count))
        return writes, trims

    def replay(self, epochs):
        """Generation of every unit after the given number of completed epochs."""
        gens = np.zeros(self.nunits, dtype=np.uint64)
        for e in range(1, epochs + 1):
            writes, trims = self.epoch(e)
            for s, c in writes:
                gens[s * self.su:(s + c) * self.su] = e
            for s, c in trims:
                gens[s * self.su:(s + c) * self.su] = TRIMMED
        return gens

    def check_after_crash(self, image, acked, offset=0):
        """A decrypted payload after a power cut during epoch acked+1: every unit must hold its
        generation as of epoch `acked`, or acked+1 if that epoch wrote it (trimmed units: anything).
        Returns a list of problems."""
        gens = self.replay(acked)
        writes, trims = self.epoch(acked + 1)
        alt = np.full(self.nunits, np.iinfo(np.uint64).max, dtype=np.uint64)
        for s, c in writes:
            alt[s * self.su:(s + c) * self.su] = acked + 1
        for s, c in trims:
            gens[s * self.su:(s + c) * self.su] = TRIMMED
        problems = []
        new_units = 0
        with open(image, "rb") as f:
            f.seek(offset)
            step = 8192
            for u in range(0, self.nunits, step):
                k = min(step, self.nunits - u)
                got = np.frombuffer(f.read(k * 512), dtype=np.uint8).reshape(k, 512)
                g = gens[u:u + k]
                a = block_pattern(self.seed, u, np.where(g == TRIMMED, 0, g))
                ok = (got == np.frombuffer(a, dtype=np.uint8).reshape(k, 512)).all(axis=1) | (g == TRIMMED)
                bad = np.nonzero(~ok)[0]
                if len(bad):
                    al = alt[u:u + k]
                    b = block_pattern(self.seed, u, np.where(al == np.iinfo(np.uint64).max, 0, al))
                    ok2 = (got == np.frombuffer(b, dtype=np.uint8).reshape(k, 512)).all(axis=1) & (al != np.iinfo(np.uint64).max)
                    new_units += int(ok2.sum())
                    for d in np.nonzero(~ok & ~ok2)[0]:
                        if len(problems) < 30:
                            problems.append(f"unit {u + d}: neither generation {int(g[d])} nor an in-flight write")
                        else:
                            problems.append("...")
                            return problems
        return problems


def parse_gen_map(text):
    """blktest's final state: lines "start count gen" (run-length encoded)."""
    runs = []
    total = 0
    for line in text.splitlines():
        p = line.split()
        if len(p) == 3 and p[0].isdigit():
            s, c, g = int(p[0]), int(p[1]), int(p[2])
            if s != total:
                raise RuntimeError(f"gap in generation map at unit {total}")
            runs.append((c, g))
            total += c
    gens = np.empty(total, dtype=np.uint64)
    pos = 0
    for c, g in runs:
        gens[pos:pos + c] = g
        pos += c
    return gens


def make_tree(root, seed, spec="mixed"):
    """Deterministic file tree; returns {relative posix path: sha256}."""
    if os.path.exists(root):
        shutil.rmtree(root)
    os.makedirs(root)
    sizes = [0, 1, 511, 512, 513, 4095, 4096, 4097, 65535, 65536, 65537, 1048575, 1048576 + 3, 7 * MiB + 17, 33 * MiB + 5]
    names = []
    for i, s in enumerate(sizes):
        names.append((f"size_{s}.bin", s))
    names.append(("unicode_\u00e1rv\u00edzt\u0171r\u0151_\u65e5\u672c\u8a9e_\u0434\u0430\u043d\u043d\u044b\u0435.txt", 12345))
    names.append(("long_" + "x" * 200 + ".dat", 777))
    if spec == "mixed":
        for d in range(4):
            for f in range(60):
                names.append((f"dir{d}/sub{f % 3}/small_{f:03d}.bin", int(gen_u64(seed, 50000 + d * 100 + f) % 20000)))
    out = {}
    for i, (name, size) in enumerate(names):
        p = os.path.join(root, *name.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        data = gen_bytes(seed, 10000 + i, size)
        with open(p, "wb") as f:
            f.write(data)
        out[name] = hashlib.sha256(data).hexdigest()
    return out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(4 * MiB)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def tree_hashes(root):
    out = {}
    for d, _, files in os.walk(root):
        for fn in files:
            p = os.path.join(d, fn)
            out[os.path.relpath(p, root).replace(os.sep, "/")] = sha256_file(p)
    return out


def compare_trees(expected, got, ignore=()):
    problems = []
    for k, h in expected.items():
        if k not in got:
            problems.append(f"missing: {k}")
        elif got[k] != h:
            problems.append(f"content differs: {k}")
    for k in got:
        if k not in expected and not any(k.startswith(i) for i in ignore):
            problems.append(f"unexpected: {k}")
    return problems


# ---- fsx journal mode (must match tests/guest/fsx.c) ----

def journal_size(seed, k):
    return 1 + gen_u64(seed, 2000000 + k) % ((3 << 20) if k % 7 == 0 else (200 << 10))


def journal_schedule(k):
    """The operations fsx journal performs for step k, in order."""
    ops = [("F", k)]
    if k % 3 == 2 and k >= 3:
        ops.append(("O", k))
    if k % 5 == 4:
        ops.append(("R", k))
    if k % 13 == 12:
        ops.append(("T", k))
    if k % 11 == 10:
        ops.append(("D", k))
    return ops


def journal_expected(seed, ack_text):
    """Replays the acknowledged operations of an fsx journal run.

    Returns (files, uncertain, config_allowed, last):
      files: {name: sha256} that must be present with exactly that content
      uncertain: names the in-flight (unacknowledged) operation may have touched
      config_allowed: acceptable sha256 values of config.dat (None: may be missing)
      last: number of acknowledged operations
    Files of the journal that are neither in files nor uncertain must not exist."""
    acks = []
    for line in ack_text.split("\r\n")[:-1]:  # a line without its terminator wasn't completely written
        p = line.split()
        if len(p) == 2 and p[0] in ("F", "O", "R", "T", "D"):
            acks.append((p[0], int(p[1])))

    expected = [op for k in range(0, (acks[-1][1] + 2) if acks else 1) for op in journal_schedule(k)]
    if acks != expected[:len(acks)]:
        raise RuntimeError(f"ack log doesn't follow the schedule: {acks[:5]}... vs {expected[:5]}...")
    nxt = expected[len(acks)] if len(acks) < len(expected) else None

    files = {}
    config = None
    name = lambda k: f"f{k:06d}.bin"

    for op, k in acks:
        if op == "F":
            files[name(k)] = bytearray(gen_bytes(seed, 1000000 + k, journal_size(seed, k)))
        elif op == "O":
            t = k - 3
            tsize = journal_size(seed, t)
            off = gen_u64(seed, 3000000 + k) % tsize
            ln = 1 + gen_u64(seed, 3000000 + k + 500000) % 70000
            if off + ln > tsize:
                ln = tsize - off
            cur = files.get(name(t))
            if cur is not None and off < len(cur):
                ln = min(ln, len(cur) - off)
                cur[off:off + ln] = gen_bytes(seed, 3000000 + k + 900000, ln)
        elif op == "R":
            config = gen_bytes(seed, 4000000 + k, 100000 + k)
        elif op == "T":
            cur = files.get(name(k - 6))
            if cur is not None:
                del cur[len(cur) // 2:]
        elif op == "D":
            files.pop(name(k - 10), None)

    uncertain = set()
    config_allowed = {hashlib.sha256(config).hexdigest() if config is not None else None}
    if nxt:
        op, k = nxt
        uncertain.add({"F": name(k), "O": name(k - 3), "T": name(k - 6), "D": name(k - 10)}.get(op, "config.dat"))
        if op == "R":
            config_allowed.add(hashlib.sha256(gen_bytes(seed, 4000000 + k, 100000 + k)).hexdigest())
            uncertain.add("config.tmp")
    uncertain.add("config.tmp")  # a leftover temporary file is fine

    return ({n: hashlib.sha256(bytes(d)).hexdigest() for n, d in files.items() if n not in uncertain},
            uncertain, config_allowed, len(acks))


def journal_check(seed, ack_text, got):
    """got: {name: sha256} of the journal directory. Returns a list of problems."""
    files, uncertain, config_allowed, n = journal_expected(seed, ack_text)
    problems = []
    for nm, h in files.items():
        if got.get(nm) != h:
            problems.append(f"{nm}: {'missing' if nm not in got else 'wrong content'} (acknowledged as durable)")
    if got.get("config.dat") not in config_allowed:
        problems.append(f"config.dat is neither the last acknowledged version nor the one being written "
                        f"({'missing' if 'config.dat' not in got else 'torn or stale'})")
    for nm in got:
        if nm not in files and nm not in uncertain and nm != "config.dat":
            problems.append(f"{nm}: exists but shouldn't (deleted, or never acknowledged)")
    return problems, n


# ---------------------------------------------------------------------------
# Images: plaintext file systems, LUKS containers (cryptsetup), partition tables
# ---------------------------------------------------------------------------

def copy_region(src, src_off, dst, dst_off, length, create=False):
    if create:
        with open(dst, "wb") as f:
            f.truncate(dst_off + length)
    with open(src, "rb") as fi, open(dst, "r+b") as fo:
        fi.seek(src_off)
        fo.seek(dst_off)
        left = length
        while left > 0:
            b = fi.read(min(8 * MiB, left))
            if not b:
                raise RuntimeError(f"{src} is shorter than expected")
            fo.write(b)
            left -= len(b)


def region_sha256(path, offset, length):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(offset)
        left = length
        while left > 0:
            b = f.read(min(8 * MiB, left))
            if not b:
                break
            h.update(b)
            left -= len(b)
    return h.hexdigest()


def sparse_file(path, size):
    if os.path.exists(path):
        os.unlink(path)
    with open(path, "wb") as f:
        f.truncate(size)


def mkntfs(path, size, label, sector=512, files=None):
    """NTFS made on Linux (ntfs-3g's mkntfs), optionally with root-directory files (ntfscp)."""
    sparse_file(path, size)
    run(["mkntfs", "-F", "-Q", "-q", "-s", str(sector), "-L", label, path])
    for name, data in (files or {}).items():
        tmp = path + ".src"
        with open(tmp, "wb") as f:
            f.write(data)
        run(["ntfscp", "-f", path, tmp, name])
        os.unlink(tmp)


def mkexfat(path, size, label, sector=512):
    sparse_file(path, size)
    run(["mkfs.exfat", "-s", str(sector), "-L", label, path])


DATA_OFFSET = 16 * MiB
CS = ["cryptsetup", "--batch-mode", "--disable-locks"]
OFFLINE = ["--force-offline-reencrypt"]


def _arg(args, name, default=None):
    return args[args.index(name) + 1] if name in args else default


class Container:
    """A LUKS container (native luksFormat header) whose payload cryptsetup encrypted.

    fmt_args: luksFormat arguments; must include --type, --cipher and --key-size.
    pw: passphrase bytes (or the key file content)."""

    def __init__(self, name, path, pw, fmt_args, payload_size, data_offset=DATA_OFFSET):
        self.name = name
        self.path = path
        self.pw = pw
        self.fmt_args = list(fmt_args)
        self.payload_size = payload_size
        self.data_offset = data_offset
        self.uuid = None
        self.sector = None
        self.luks1 = _arg(self.fmt_args, "--type") == "luks1"

    @property
    def total_size(self):
        return self.data_offset + self.payload_size

    def create(self, plain_image=None, vk=None):
        cipher = _arg(self.fmt_args, "--cipher")
        key_bits = int(_arg(self.fmt_args, "--key-size"))
        vk = vk or os.urandom(key_bits // 8)
        self.vk = vk                    # for decrypt_region()
        vkfile = self.path + ".vk"
        with open(vkfile, "wb") as f:
            f.write(vk)
        try:
            sparse_file(self.path, self.total_size)
            off = (["--align-payload", str(self.data_offset // 512)] if self.luks1
                   else ["--offset", str(self.data_offset // 512)])
            run(CS + ["luksFormat", "--key-file", "-", "--volume-key-file", vkfile] + off + self.fmt_args + [self.path], self.pw)
            if self.luks1:
                self.sector = 512
            else:
                seg = json.loads(run(["cryptsetup", "luksDump", "--dump-json-metadata", self.path]).stdout)["segments"]["0"]
                assert int(seg["offset"]) == self.data_offset, seg
                self.sector = int(seg["sector_size"])
            with open(self.path, "rb") as f:
                self.uuid = f.read(208)[168:204].decode()
            if plain_image:
                # cryptsetup encrypts a scratch copy with the same volume key; we only move ciphertext
                scratch = self.path + ".scratch"
                if os.path.exists(scratch):
                    os.unlink(scratch)
                shutil.copyfile(plain_image, scratch)
                with open(scratch, "r+b") as f:
                    f.truncate(self.payload_size + 2 * DATA_OFFSET)
                run(CS + OFFLINE + ["reencrypt", "--encrypt", "--type", "luks2", "--cipher", cipher, "--key-size", str(key_bits),
                                    "--sector-size", str(self.sector), "--volume-key-file", vkfile, "--pbkdf", "pbkdf2",
                                    "--pbkdf-force-iterations", "1000", "--reduce-device-size", str(2 * DATA_OFFSET // 512) + "s",
                                    "--key-file", "-", scratch], b"scratch")
                info = json.loads(run(["cryptsetup", "luksDump", "--dump-json-metadata", scratch]).stdout)
                seg = info["segments"]["0"]
                assert int(seg["offset"]) == DATA_OFFSET and int(seg["iv_tweak"]) == 0, seg
                copy_region(scratch, DATA_OFFSET, self.path, self.data_offset, self.payload_size)
                os.unlink(scratch)
        finally:
            os.unlink(vkfile)
        return self

    def header_hash(self, disk=None, base=0):
        return region_sha256(disk or self.path, base, self.data_offset)

    def decrypt_to(self, plain_image, disk=None, base=0):
        """Decrypts the payload with cryptsetup (offline reencrypt --decrypt) into plain_image."""
        tmp = plain_image + ".container"
        hdr = plain_image + ".hdr"
        for f in (tmp, hdr):
            if os.path.exists(f):
                os.unlink(f)
        copy_region(disk or self.path, base, tmp, 0, self.total_size, create=True)
        if self.luks1:  # offline LUKS1 reencryption needs a loop device: convert (metadata only)
            run(CS + ["convert", "--type", "luks2", tmp])
        run(CS + OFFLINE + ["reencrypt", "--decrypt", "--header", hdr, "--key-file", "-", tmp], self.pw)
        # cryptsetup moves the plaintext to the start of the device
        copy_region(tmp, 0, plain_image, 0, self.payload_size, create=True)
        os.unlink(tmp)
        os.unlink(hdr)

    def decrypt_region(self, offset, length, disk=None, base=0):
        with open(disk or self.path, "rb") as f:
            f.seek(base + self.data_offset + offset)
            data = f.read(length)
        assert len(data) == length
        return self._crypt_region(offset, data, False)

    def encrypt_region(self, offset, plaintext):
        """Encrypts plaintext into the payload at offset (the inverse of decrypt_region)."""
        data = self._crypt_region(offset, plaintext, True)
        with open(self.path, "r+b") as f:
            f.seek(self.data_offset + offset)
            f.write(data)

    def _crypt_region(self, offset, data, encrypt):
        """De- or encrypts payload bytes at offset with OpenSSL (Python cryptography), for
        containers too big for cryptsetup's whole-payload decryption. The IV rules are dm-crypt's:
        the IV sector counts 512-byte units from the start of the payload (also with bigger
        encryption sectors); plain64 is that number, little-endian, in 16 bytes; plain truncates
        it to 32 bits; essiv:sha256 encrypts it with AES under SHA-256(volume key). check_oracle()
        compares this against cryptsetup."""
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        import hashlib as _h
        cipher = _arg(self.fmt_args, "--cipher")
        _, mode, iv = cipher.split("-", 2)          # aes-xts-plain64, aes-cbc-essiv:sha256, ...
        length = len(data)
        assert cipher.startswith("aes-") and offset % self.sector == 0 and length % self.sector == 0
        out = bytearray()
        essiv = None
        if iv.startswith("essiv"):
            essiv = Cipher(algorithms.AES(_h.sha256(self.vk).digest()), modes.ECB()).encryptor()
        for i in range(0, length, self.sector):
            n = (offset + i) // 512
            if iv == "plain":
                n &= 0xffffffff
            ivb = n.to_bytes(16, "little")
            blk = data[i:i + self.sector]
            if mode == "xts":
                c = Cipher(algorithms.AES(self.vk), modes.XTS(ivb))
            elif mode == "cbc":
                c = Cipher(algorithms.AES(self.vk), modes.CBC(essiv.update(ivb) if essiv else ivb))
            else:
                raise ValueError(cipher)
            d = c.encryptor() if encrypt else c.decryptor()
            out += d.update(blk) + d.finalize()
        return bytes(out)


# ---- LUKS2 header surgery (as in tests/unit/gen_luks_images.py) ----

def read_hdr(path, off):
    with open(path, "rb") as f:
        f.seek(off)
        b = f.read(4096)
        size = struct.unpack(">Q", b[8:16])[0]
        f.seek(off)
        return bytearray(f.read(size))


def write_hdr(path, off, area, csum_alg="sha256"):
    area = bytearray(area)
    area[448:512] = bytes(64)
    h = hashlib.new(csum_alg, bytes(area)).digest()
    area[448:448 + len(h)] = h
    with open(path, "r+b") as f:
        f.seek(off)
        f.write(area)


def rewrite_json(path, fn=None, raw=None, which=("primary", "secondary"), seq_bump=1, label=None):
    prim = read_hdr(path, 0)
    size = len(prim)
    for name in which:
        off = 0 if name == "primary" else size
        area = read_hdr(path, off)
        js = json.loads(bytes(area[4096:]).split(b"\0", 1)[0])
        if fn:
            fn(js)
        text = raw if raw is not None else json.dumps(js, separators=(",", ":")).encode()
        assert len(text) < size - 4096
        area[4096:] = text + bytes(size - 4096 - len(text))
        seq = struct.unpack(">Q", area[16:24])[0] + seq_bump
        area[16:24] = struct.pack(">Q", seq)
        if label is not None:
            area[24:72] = label.encode().ljust(48, b"\0")
        write_hdr(path, off, area)


def corrupt(path, off, n=16):
    with open(path, "r+b") as f:
        f.seek(off)
        f.write(os.urandom(n))


def make_gpt_disk(path, parts, size, sector=512):
    """parts: list of (container_path, container_size, type_code). Returns partition byte offsets."""
    sparse_file(path, size)
    cmd = ["sgdisk", "-o"]
    if sector != 512:
        cmd = ["sgdisk", "-o"]
    for i, (_, csize, typ) in enumerate(parts, 1):
        cmd += [f"-n{i}:0:+{csize // 1024}K", f"-t{i}:{typ}", f"-c{i}:part{i}"]
    run(cmd + [path])
    offsets = []
    for i, (cpath, csize, _) in enumerate(parts, 1):
        out = run(["sgdisk", "-i", str(i), path]).stdout.decode()
        first = int(re.search(r"First sector: (\d+)", out).group(1))
        offsets.append(first * 512)
        copy_region(cpath, 0, path, first * 512, csize)
    return offsets


def make_mbr_disk(path, parts, size):
    """parts: list of (container_path, container_size, mbr_type). Partitions start at 1 MiB, aligned."""
    sparse_file(path, size)
    entries = b""
    offsets = []
    pos = MiB
    for cpath, csize, typ in parts:
        lba, cnt = pos // 512, csize // 512
        entries += struct.pack("<B3sB3sII", 0, b"\xfe\xff\xff", typ, b"\xfe\xff\xff", lba, cnt)
        copy_region(cpath, 0, path, pos, csize)
        offsets.append(pos)
        pos += (csize + MiB - 1) // MiB * MiB
    mbr = bytearray(512)
    mbr[440:444] = os.urandom(4)
    mbr[446:446 + len(entries)] = entries
    mbr[510:512] = b"\x55\xaa"
    with open(path, "r+b") as f:
        f.write(mbr)
    return offsets


# ---------------------------------------------------------------------------
# File system checks on the host
# ---------------------------------------------------------------------------

def _ntfs_as_512(image):
    """7-Zip only reads NTFS with 512-byte sectors. Large-sector images get a copy whose
    boot sector describes the same layout in 512-byte units (everything else in NTFS is
    addressed in clusters or bytes, and fixups always use a 512-byte stride)."""
    with open(image, "rb") as f:
        bs = bytearray(f.read(512))
    if bs[3:11] != b"NTFS    ":
        raise RuntimeError(f"{image}: no NTFS boot sector")
    bps = struct.unpack_from("<H", bs, 11)[0]
    if bps == 512:
        return image, False
    k = bps // 512
    spc = bs[13]
    spc = spc if spc <= 0x80 else 1 << (256 - spc)
    nspc = spc * k
    struct.pack_into("<H", bs, 11, 512)
    bs[13] = nspc if nspc <= 0x80 else 256 - (nspc.bit_length() - 1)
    struct.pack_into("<Q", bs, 40, struct.unpack_from("<Q", bs, 40)[0] * k)
    tmp = image + ".512"
    run(["cp", "--reflink=auto", "--sparse=always", image, tmp])
    with open(tmp, "r+b") as f:
        f.write(bs)
    return tmp, True


def ntfs_extract(image, outdir):
    """Extracts an NTFS image with 7-Zip (an NTFS reader independent of ntfs-3g)."""
    if os.path.exists(outdir):
        shutil.rmtree(outdir)
    os.makedirs(outdir)
    src, tmp = _ntfs_as_512(image)
    try:
        r = run(["7z", "x", "-y", "-snl", f"-o{outdir}", src], check=False)
    finally:
        if tmp:
            os.unlink(src)
    if r.returncode != 0:
        raise RuntimeError(f"7z couldn't extract {image}: {(r.stdout + r.stderr).decode(errors='replace')[-1500:]}")
    # 7-Zip shows NTFS metadata as [SYSTEM] and $-files; drop them
    for n in os.listdir(outdir):
        if n.startswith("$") or n.startswith("[") or n == "System Volume Information":
            p = os.path.join(outdir, n)
            shutil.rmtree(p) if os.path.isdir(p) else os.unlink(p)
    return tree_hashes(outdir)


def ntfs_check(image):
    """ntfs-3g's consistency check (no changes). Returns (ok, output)."""
    r = run(["ntfsfix", "-n", image], check=False)
    out = (r.stdout + r.stderr).decode(errors="replace")
    return r.returncode == 0 and "corrupt" not in out.lower(), out


def exfat_check(image):
    r = run(["fsck.exfat", "-n", "-v", image], check=False)
    return r.returncode == 0, (r.stdout + r.stderr).decode(errors="replace")


class ExFat:
    """Minimal read-only exFAT reader, written from the specification (an oracle
    independent of both Windows and exfatprogs)."""

    def __init__(self, path):
        self.f = open(path, "rb")
        bs = self.f.read(512)
        if bs[3:11] != b"EXFAT   ":
            raise RuntimeError("not exFAT")
        self.fat_off = struct.unpack_from("<I", bs, 80)[0]
        self.heap_off = struct.unpack_from("<I", bs, 88)[0]
        self.clusters = struct.unpack_from("<I", bs, 92)[0]
        self.root = struct.unpack_from("<I", bs, 96)[0]
        self.bps = 1 << bs[108]
        self.spc = 1 << bs[109]
        self.csize = self.bps * self.spc

    def close(self):
        self.f.close()

    def fat(self, c):
        self.f.seek(self.fat_off * self.bps + c * 4)
        return struct.unpack("<I", self.f.read(4))[0]

    def read_chain(self, first, length, nofat):
        out = bytearray()
        if first == 0 or length == 0:
            return bytes(out)
        c = first
        n = (length + self.csize - 1) // self.csize
        for i in range(n):
            if c < 2 or c >= self.clusters + 2:
                raise RuntimeError(f"bad cluster {c}")
            self.f.seek(self.heap_off * self.bps + (c - 2) * self.csize)
            out += self.f.read(self.csize)
            c = c + 1 if nofat else self.fat(c)
        return bytes(out[:length])

    def dir_entries(self, data):
        i = 0
        while i + 32 <= len(data):
            t = data[i]
            if t == 0:
                return
            if t == 0x85:
                sec = data[i + 1]
                attrs = struct.unpack_from("<H", data, i + 4)[0]
                se = data[i + 32:i + 64]
                if se[0] != 0xC0:
                    raise RuntimeError("missing stream extension")
                flags = se[1]
                namelen = se[3]
                vlen = struct.unpack_from("<Q", se, 8)[0]
                first = struct.unpack_from("<I", se, 20)[0]
                dlen = struct.unpack_from("<Q", se, 24)[0]
                name = b""
                for k in range(2, sec + 1):
                    ne = data[i + 32 * k:i + 32 * k + 32]
                    if ne[0] != 0xC1:
                        raise RuntimeError("missing file name entry")
                    name += ne[2:32]
                name = name[:namelen * 2].decode("utf-16-le")
                yield name, bool(attrs & 0x10), first, vlen, dlen, bool(flags & 2)
                i += 32 * (sec + 1)
            else:
                i += 32

    def walk(self, first=None, length=None, nofat=False, prefix=""):
        if first is None:
            # root directory: follow the FAT to its end
            data = bytearray()
            c = self.root
            while 2 <= c < self.clusters + 2:
                self.f.seek(self.heap_off * self.bps + (c - 2) * self.csize)
                data += self.f.read(self.csize)
                c = self.fat(c)
        else:
            data = self.read_chain(first, length, nofat)
        for name, isdir, cl, vlen, dlen, nf in self.dir_entries(bytes(data)):
            p = prefix + name
            if isdir:
                yield from self.walk(cl, dlen, nf, p + "/")
            else:
                yield p, cl, vlen, dlen, nf

    def tree_hashes(self):
        out = {}
        for p, cl, vlen, dlen, nf in self.walk():
            data = self.read_chain(cl, dlen, nf)[:vlen]
            out[p] = hashlib.sha256(data).hexdigest()
        return out


# ---------------------------------------------------------------------------
# QMP
# ---------------------------------------------------------------------------

class QMP:
    def __init__(self, path=QMP_SOCK):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(60)
        self.s.connect(path)
        self.f = self.s.makefile("rwb", buffering=0)
        try:
            self.f.readline()
            self.events = []
            self.cmd("qmp_capabilities")
        except BaseException:
            self.close()
            raise

    def cmd(self, name, **args):
        msg = {"execute": name}
        if args:
            msg["arguments"] = args
        self.f.write((json.dumps(msg) + "\n").encode())
        while True:
            resp = json.loads(self.f.readline().decode())
            if "event" in resp:
                self.events.append(resp)
                continue
            if "error" in resp:
                raise RuntimeError(f"QMP {name} failed: {resp['error']}")
            return resp.get("return")

    def close(self):
        # the makefile() wrapper holds its own reference: the socket (and QEMU's only QMP
        # client slot) stays open until both are closed
        self.f.close()
        self.s.close()


def volume_key(image, pw, header=None):
    """A LUKS container's volume key, as cryptsetup recovers it with the passphrase."""
    args = ["cryptsetup", "luksDump", "--dump-volume-key", "--batch-mode", "--key-file", "-"]
    if header:
        args += ["--header", header]
    r = subprocess.run(args + [image], input=pw.encode(), stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, check=True)
    text = r.stdout.decode()
    m = re.search(r"MK dump:\s*((?:[0-9a-f]{2}\s+)+)", text + "\n")
    if not m:
        raise RuntimeError("no volume key in cryptsetup's output:\n" + text)
    return bytes.fromhex("".join(m.group(1).split()))


def find_keys(dump, keys, context=None):
    """{name: [(piece, offset)]} of the 16-byte pieces of each key found in a memory dump
    (piece k = key bytes 16k..16k+15). AES key schedules start with the key itself, so a
    schedule in memory is found too. context: a list that gets a hex dump around each find."""
    import mmap
    found = {}
    with open(dump, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for name, key in keys.items():
            for i in range(0, len(key) - 15, 16):
                piece = key[i:i + 16]
                pos = m.find(piece)
                while pos != -1 and len(found.get(name, [])) < 16:
                    found.setdefault(name, []).append((i // 16, pos))
                    if context is not None and len(context) < 8:
                        a = max(0, (pos & ~15) - 96)
                        rows = [f"  {a + j:#012x}: {m[a + j:a + j + 16].hex(' ')}" for j in range(0, 224, 16)]
                        context.append(f"{name} piece {i // 16} at {pos:#x}:\n" + "\n".join(rows))
                    pos = m.find(piece, pos + 1)
    return found


def qmp(name, **args):
    q = QMP()
    try:
        return q.cmd(name, **args)
    finally:
        q.close()


# ---------------------------------------------------------------------------
# A disk with a volatile write cache (tests/nbd_cache_server.py)
# ---------------------------------------------------------------------------

class CacheDisk:
    def __init__(self, ident, image, atom=4096):
        self.ident, self.image = ident, image
        os.makedirs(WORK, exist_ok=True)
        self.sock = os.path.join(WORK, f"nbd_{ident}.sock")
        self.ctl_sock = os.path.join(WORK, f"nbd_{ident}.ctl")
        for f in (self.sock, self.ctl_sock):
            if os.path.exists(f):
                os.unlink(f)
        self.proc = subprocess.Popen(["/usr/bin/python3", os.path.join(ROOT, "tests", "nbd_cache_server.py"), image, self.sock,
                                      self.ctl_sock, "--atom", str(atom)], stdout=subprocess.DEVNULL,
                                     stderr=open(os.path.join(WORK, f"nbd_{ident}.log"), "ab"))
        deadline = time.time() + 10
        while not (os.path.exists(self.sock) and os.path.exists(self.ctl_sock)):
            if time.time() > deadline or self.proc.poll() is not None:
                raise RuntimeError(f"NBD server didn't start; see {os.path.join(WORK, f'nbd_{ident}.log')}")
            time.sleep(0.05)

    def ctl(self, line):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(600)
        s.connect(self.ctl_sock)
        try:
            s.sendall((line + "\n").encode())
            resp = s.makefile("r").readline().strip()
        finally:
            s.close()
        if resp.startswith("ERR"):
            raise RuntimeError(f"NBD control {line}: {resp}")
        return json.loads(resp) if resp.startswith("{") else resp

    def stats(self):
        return self.ctl("STATS")

    def crash(self, seed, p=0.5):
        return self.ctl(f"CRASH {seed} {p}")

    def stop(self):
        if self.proc.poll() is None:
            try:
                self.ctl("QUIT")
            except Exception:
                pass
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


# ---------------------------------------------------------------------------
# The VM
# ---------------------------------------------------------------------------

class VM:
    def __init__(self, endpoint="http://127.0.0.1:5985/wsman", user="admin", password="KvmTest123!"):
        import winrm
        self.winrm = winrm
        self.endpoint, self.user, self.password = endpoint, user, password
        self.usb = {}          # id -> image
        self.boot_recoveries = []  # what wait_boot() had to do (reported by the harness)
        self.usb_args = {}     # id -> (image, attach() keyword arguments), to plug back in after a power cut
        self.nvme_ports = {}   # id -> PCIe root port of a hot-plugged NVMe disk
        self.httpd = None
        self.serve_dir = None

    # ---- lifecycle ----

    def running(self):
        pid = os.path.join(VM_DIR, "qemu.pid")
        if not os.path.exists(pid):
            return False
        try:
            os.kill(int(open(pid).read().strip()), 0)
            return True
        except (OSError, ValueError):
            return False

    def start(self):
        if not self.running():
            run(["make", "-s", "-C", ROOT, "start"])
        if not self.wait(900):
            raise RuntimeError("WinRM didn't come up")

    def stop(self):
        run(["make", "-s", "-C", ROOT, "stop"], check=False)
        self.usb.clear()
        self.usb_args.clear()
        self.nvme_ports.clear()

    def wait(self, seconds=600):
        deadline = time.time() + seconds
        while time.time() < deadline:
            try:
                code, out, _ = self.ps("Write-Output WINRM_OK", timeout=15)
                if code == 0 and "WINRM_OK" in out:
                    return True
            except Exception:
                pass
            time.sleep(3)
        return False

    def reboot(self, timeout=900):
        """Guest-initiated restart (orderly shutdown)."""
        try:
            self.ps("shutdown.exe /r /t 0 /f", timeout=30)
        except Exception:
            pass
        time.sleep(20)
        if self.wait_boot(timeout):
            return
        # After many warm resets in one QEMU process the emulated TPM can leave Windows Boot
        # Manager unable to unlock the BitLocker system disk (0xc000000f, before any driver of
        # ours runs). A fresh QEMU and TPM emulator cure it; the test disks are plugged back in.
        shot = self.diagnose("reboot")
        self.boot_recoveries.append("QEMU and swtpm restarted: the boot manager couldn't start Windows after a reboot")
        disks = dict(self.usb_args)
        self._quit_qemu()
        self.usb.clear()
        self.usb_args.clear()
        self.nvme_ports.clear()
        run(["make", "-s", "-C", ROOT, "start"])
        if not self.wait_boot(timeout):
            raise RuntimeError(f"VM didn't come back after a reboot ({shot}), nor after restarting QEMU: " + self.diagnose("reboot2"))
        for ident, (image, kw) in disks.items():
            self.attach(ident, image, **kw)

    def power_cut(self, cache_disks=(), seed=0, p=0.5, timeout=900):
        """A power cut of the whole machine: the volatile-cache disks lose (some of) their
        unflushed writes, then QEMU (and the TPM emulator) are stopped and started again,
        the USB disks are plugged back in, and Windows boots. Returns the crash summaries.

        The cut of the disks under test happens while the guest runs (from then on they fail
        every request, so nothing written later can be acknowledged). QEMU's "stop" flushes
        the system disk, which keeps C: consistent; it isn't under test. A fresh QEMU process
        is used rather than system_reset: after repeated warm resets the emulated TPM ends up
        in a state where Windows Boot Manager can't unlock the BitLocker-protected system disk
        (0xc000000f at the recovery screen) until QEMU and swtpm restart."""
        res = [cd.crash(seed + i, p) for i, cd in enumerate(cache_disks)]
        self._quit_qemu()
        for cd in cache_disks:
            cd.ctl("POWERON")
        disks = dict(self.usb_args)
        self.usb.clear()
        self.usb_args.clear()
        self.nvme_ports.clear()
        run(["make", "-s", "-C", ROOT, "start"])
        if not self.wait_boot(timeout):
            raise RuntimeError("VM didn't come back after the power cut: " + self.diagnose("powercut"))
        for ident, (image, kw) in disks.items():
            self.attach(ident, image, **kw)
        return res

    def _quit_qemu(self):
        """Stops and quits QEMU (no guest shutdown), then the TPM emulator."""
        pid_file = os.path.join(VM_DIR, "qemu.pid")
        pid = int(open(pid_file).read().strip()) if os.path.exists(pid_file) else None
        q = QMP()
        try:
            q.cmd("stop")
            try:
                q.cmd("quit")
            except Exception:
                pass                    # QEMU may close the socket before replying
        finally:
            try:
                q.close()
            except Exception:
                pass
        deadline = time.time() + 60
        while pid and time.time() < deadline:
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(0.5)
        run(["make", "-s", "-C", ROOT, "stop"], check=False)       # swtpm and pid files

    # ---- system sleep ----

    SUSPEND_PS = ("Add-Type -Namespace WL -Name Power -MemberDefinition "
                  "'[DllImport(\"powrprof.dll\")] public static extern bool SetSuspendState(bool hibernate, bool force, bool noWakeEvents);'\n"
                  "Start-Sleep 2\n[WL.Power]::SetSuspendState($false, $false, $false)\n")

    @staticmethod
    def encoded_ps(script):
        import base64
        return "powershell -NoProfile -NonInteractive -EncodedCommand " + base64.b64encode(script.encode("utf-16-le")).decode()

    @staticmethod
    def wait_status(want, timeout):
        """Waits for one of QEMU's run states in want; returns the last state seen."""
        deadline = time.time() + timeout
        st = "?"
        while time.time() < deadline:
            try:
                st = qmp("query-status")["status"]
            except Exception:
                st = "?"
            if st in want:
                return st
            time.sleep(1)
        return st

    def suspend(self, seconds=20, timeout=600):
        """Sleep (S3), as Start > Power > Sleep does it; a wake event after `seconds`."""
        self.spawn(self.encoded_ps(self.SUSPEND_PS))
        st = self.wait_status(("suspended",), 300)
        if st != "suspended":
            raise RuntimeError(f"the guest didn't go to sleep (QEMU status {st}): " + self.diagnose("sleep"))
        log(f"guest asleep (S3) for {seconds} s")
        time.sleep(seconds)
        qmp("system_wakeup")
        if not self.wait(timeout):
            raise RuntimeError("the guest didn't wake up: " + self.diagnose("wake"))

    def dump_ram(self, path):
        """Writes the guest's physical memory to path (an ELF core; the guest is paused meanwhile)."""
        if os.path.exists(path):
            os.unlink(path)
        qmp("dump-guest-memory", paging=False, protocol="file:" + os.path.abspath(path))
        return path

    def hibernate(self, keep=None, while_off=None, timeout=900, cmd="shutdown.exe /h", at_poweroff=None):
        """Hibernation (S4): Windows saves its memory to hiberfil.sys and powers off. QEMU, paused
        at the power-off, is quit and while_off() runs (the machine is off: images can be read on
        the host). QEMU starts again paused, the test disks in keep (default: all) are plugged in
        before the firmware runs, like disks that stayed connected, and Windows resumes.
        Returns {ident: (image, attach arguments)} of the disks left out."""
        self.spawn(cmd)
        st = self.wait_status(("shutdown",), 900)
        if st != "shutdown":
            raise RuntimeError(f"the guest didn't hibernate (QEMU status {st}): " + self.diagnose("hibernate"))
        log(f"guest hibernated (S4) and powered off ({cmd})")
        failure = None
        if at_poweroff:
            try:
                at_poweroff()           # QEMU still holds the guest's memory
            except Exception as e:      # resume anyway, so the test can clean up; report it afterwards
                failure = e
        disks = dict(self.usb_args)
        self._quit_qemu()
        self.usb.clear()
        self.usb_args.clear()
        self.nvme_ports.clear()
        if while_off:
            while_off()
        keep = set(disks) if keep is None else set(keep)
        r = subprocess.run(["make", "-s", "-C", ROOT, "start"], env=dict(os.environ, WL_START_PAUSED="1"),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        if r.returncode != 0:
            raise RuntimeError("make start failed: " + r.stdout.decode(errors="replace")[-2000:])
        for ident in sorted(keep):
            image, kw = disks[ident]
            self.attach(ident, image, **kw)
        qmp("cont")
        if not self.wait_boot(timeout):
            raise RuntimeError("the guest didn't resume from hibernation: " + self.diagnose("resume"))
        if failure:
            raise failure
        return {i: d for i, d in disks.items() if i not in keep}

    def wait_boot(self, timeout=900):
        """Waits for Windows after a reset. Now and then Windows Boot Manager stops at its
        recovery screen after an unclean reset ("Your PC couldn't turn off properly",
        0xc000000f), before Windows or any driver of ours runs; it waits for a key and
        eventually powers off. Do what a user would: press Enter, or press reset if the
        guest powered off. (Nothing of the guest's has touched the test disks by then.)"""
        deadline = time.time() + timeout
        start = time.time()
        last_key = start
        time.sleep(15)
        while time.time() < deadline:
            if self.wait(30):
                return True
            try:
                st = qmp("query-status")["status"]
            except Exception:
                st = "?"
            if st == "shutdown":
                self.boot_recoveries.append("reset after a guest power-off at the boot manager")
                q = QMP()
                try:
                    q.cmd("system_reset")
                    q.cmd("cont")
                finally:
                    q.close()
                last_key = time.time()
            elif time.time() - start > 120 and time.time() - last_key > 60:
                self.diagnose("boot")
                self.boot_recoveries.append("Enter at the boot screen")
                try:
                    qmp("send-key", keys=[{"type": "qcode", "data": "ret"}])
                except Exception:
                    pass
                last_key = time.time()
        return False

    def diagnose(self, tag):
        """QEMU's run state and a screenshot of the guest screen (for a VM that doesn't answer)."""
        shot = os.path.join(WORK, f"screen_{tag}_{time.strftime('%H%M%S')}.png")
        try:
            q = QMP()
            try:
                st = q.cmd("query-status")
                q.cmd("screendump", filename=shot, format="png")
            finally:
                q.close()
            return f"QEMU status {st}, screenshot {shot}"
        except Exception as e:
            return f"QEMU unreachable ({e!r}); see {os.path.join(VM_DIR, 'qemu.log')}"

    def hard_reset(self, timeout=900):
        """Presses reset: no flush, no shutdown (a power cut for the guest)."""
        qmp("system_reset")
        if not self.wait_boot(timeout):
            raise RuntimeError("VM didn't come back after a reset: " + self.diagnose("reset"))

    # ---- commands ----

    LOADER = ("$s = [Console]::In.ReadToEnd(); "
              "Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s.Trim())))")

    def ps(self, script, timeout=600, check=False):
        import base64
        s = self.winrm.Session(self.endpoint, auth=(self.user, self.password), transport="basic",
                               read_timeout_sec=timeout + 30, operation_timeout_sec=timeout)
        script = "$ProgressPreference='SilentlyContinue'\n" + script
        p = s.protocol
        shell = p.open_shell()
        try:
            enc = base64.b64encode(self.LOADER.encode("utf-16-le")).decode()
            cmd = p.run_command(shell, "powershell", ["-NoProfile", "-NonInteractive", "-EncodedCommand", enc])
            p.send_command_input(shell, cmd, base64.b64encode(script.encode("utf-8")) + b"\r\n", end=True)
            raw_out, raw_err, code = p.get_command_output(shell, cmd)
            p.cleanup_command(shell, cmd)
        finally:
            p.close_shell(shell)
        if raw_err.startswith(b"#< CLIXML"):
            raw_err = s._clean_error_msg(raw_err)
            if isinstance(raw_err, bytes) and raw_err.startswith(b"#< CLIXML"):
                raw_err = b""  # progress records only
        out = raw_out.decode("utf-8", errors="replace")
        err = raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, bytes) else raw_err
        if check and code != 0:
            raise RuntimeError(f"PowerShell failed ({code}):\n{script[:3000]}\n--- stdout ---\n{out[-4000:]}\n--- stderr ---\n{err[-4000:]}")
        return code, out, err

    def winluks(self, args, passphrase=None, timeout=600, check=False, env=None):
        """Runs winluks.exe; passphrase (str) is piped on stdin (one line); env: {name: value}."""
        if passphrase is not None:
            esc = passphrase.replace("'", "''")
            # PowerShell 5.1 pipes to native programs in ASCII unless told otherwise
            script = ("$OutputEncoding = New-Object System.Text.UTF8Encoding $false\n"
                      f"$p = '{esc}'\n"
                      f"$out = $p | & '{GUEST_DIR}\\winluks.exe' {args} 2>&1\n")
        else:
            script = f"$out = & '{GUEST_DIR}\\winluks.exe' {args} 2>&1\n"
        script = "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false\n" + script
        for k, v in (env or {}).items():
            script = f"$env:{k} = '{v}'\n" + script
        script += "$rc = $LASTEXITCODE\n$out | ForEach-Object { \"$_\" }\nWrite-Output \"WINLUKS_RC=$rc\"\n"
        code, out, err = self.ps(script, timeout=timeout)
        m = re.search(r"WINLUKS_RC=(-?\d+)", out)
        rc = int(m.group(1)) if m else -1
        out = re.sub(r"WINLUKS_RC=-?\d+\s*", "", out)
        if check and rc != 0:
            raise RuntimeError(f"winluks {args} failed ({rc}):\n{out}\n{err}")
        return rc, out

    def spawn(self, cmdline):
        """Starts a guest process that outlives the WinRM shell (WinRM kills its own children
        when the shell closes); returns its PID."""
        esc = cmdline.replace("'", "''")
        code, out, err = self.ps(f"$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{{CommandLine='{esc}'}}\n"
                                 "Write-Output (\"PID=\" + $r.ProcessId + \" RV=\" + $r.ReturnValue)", timeout=60)
        m = re.search(r"PID=(\d+) RV=0", out)
        if not m:
            raise RuntimeError(f"spawning {cmdline} failed: {out} {err}")
        return int(m.group(1))

    def run_interactive(self, cmdline, wait=True, timeout=300):
        """Runs a command elevated on the interactive desktop (session 1, the logged-on admin),
        as a user would; returns its exit code (None if not waiting)."""
        esc = cmdline.replace("'", "''")
        code, out, err = self.ps(
            "$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c ' + '" + esc + "')\n"
            "$p = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest\n"
            "Register-ScheduledTask -TaskName wlinteractive -Action $a -Principal $p -Force | Out-Null\n"
            "Start-ScheduledTask -TaskName wlinteractive", timeout=120)
        if code != 0:
            raise RuntimeError(f"couldn't start {cmdline} interactively: {err}")
        if not wait:
            return None
        deadline = time.time() + timeout
        while time.time() < deadline:
            time.sleep(2)
            code, out, _ = self.ps("$t = Get-ScheduledTask -TaskName wlinteractive; $i = $t | Get-ScheduledTaskInfo; "
                                   "\"STATE=$($t.State) RESULT=$($i.LastTaskResult)\"", timeout=60)
            m = re.search(r"STATE=(\w+) RESULT=(-?\d+)", out)
            if m and m.group(1) != "Running":
                return int(m.group(2))
        raise RuntimeError(f"{cmdline} didn't finish on the desktop")

    def kill(self, pid):
        self.ps(f"Stop-Process -Id {pid} -Force -ErrorAction SilentlyContinue", timeout=60)

    def alive(self, pid):
        code, out, _ = self.ps(f"if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{ 'ALIVE' }}", timeout=60)
        return "ALIVE" in out

    def hold_open(self, path, seconds=3600, mode="ReadWrite"):
        """A process holding a file open (FileShare.ReadWrite); returns its PID."""
        pid = self.spawn(f"powershell -NoProfile -WindowStyle Hidden -Command \"$f=[IO.File]::Open('{path}','OpenOrCreate','{mode}','ReadWrite'); "
                         f"Start-Sleep {seconds}\"")
        for _ in range(30):
            code, out, _ = self.ps(f"(Get-Process -Id {pid} -ErrorAction SilentlyContinue).HandleCount", timeout=60)
            if out.strip().isdigit():
                time.sleep(2)  # give it time to open the file
                return pid
            time.sleep(1)
        raise RuntimeError("holder process didn't start")

    # ---- file transfer (HTTP from the QEMU user-net host address 10.0.2.2) ----

    def _serve(self):
        if self.httpd:
            return
        self.serve_dir = tempfile.mkdtemp(prefix="winluks_serve_")

        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *a):
                pass

        self.httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=self.serve_dir))
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def push(self, files, dest_dir=GUEST_DIR):
        """Copies host files into a guest directory, verifying their hashes."""
        self._serve()
        port = self.httpd.server_address[1]
        lines = [f"New-Item -ItemType Directory -Force '{dest_dir}' | Out-Null", "$ErrorActionPreference='Stop'"]
        for f in files:
            name = os.path.basename(f)
            shutil.copy2(f, os.path.join(self.serve_dir, name))
            h = sha256_file(f).upper()
            lines.append(f"Invoke-WebRequest -UseBasicParsing -Uri 'http://10.0.2.2:{port}/{name}' -OutFile '{dest_dir}\\{name}.part'")
            lines.append(f"if ((Get-FileHash '{dest_dir}\\{name}.part' -Algorithm SHA256).Hash -ne '{h}') {{ throw 'hash mismatch: {name}' }}")
            lines.append(f"Move-Item -Force '{dest_dir}\\{name}.part' '{dest_dir}\\{name}'")
        self.ps("\n".join(lines), timeout=1800, check=True)

    def push_tree(self, local_root, dest_dir):
        """Copies a directory tree into the guest (as a zip, extracted there)."""
        self._serve()
        z = shutil.make_archive(os.path.join(self.serve_dir, "tree"), "zip", local_root)
        port = self.httpd.server_address[1]
        self.ps(f"$ErrorActionPreference='Stop'\n"
                f"Remove-Item -Recurse -Force '{dest_dir}' -ErrorAction SilentlyContinue\n"
                f"Invoke-WebRequest -UseBasicParsing -Uri 'http://10.0.2.2:{port}/{os.path.basename(z)}' -OutFile 'C:\\tree.zip'\n"
                f"Add-Type -AssemblyName System.IO.Compression.FileSystem\n"
                f"[IO.Compression.ZipFile]::ExtractToDirectory('C:\\tree.zip', '{dest_dir}')\n"
                f"Remove-Item 'C:\\tree.zip'", timeout=1800, check=True)

    def guest_tree_hashes(self, root):
        """{relative posix path: sha256} of a guest directory."""
        code, out, err = self.ps(
            f"$root = (Resolve-Path -LiteralPath '{root}').ProviderPath.TrimEnd('\\')\n"
            "Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object { $_.FullName -notlike '*System Volume Information*' -and $_.FullName -notlike '*$RECYCLE.BIN*' } | ForEach-Object {\n"
            "  $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash\n"
            "  $rel = $_.FullName.Substring($root.Length + 1).Replace('\\', '/')\n"
            "  Write-Output (\"H \" + $h + \" \" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($rel)))\n"
            "}", timeout=3600)
        res = {}
        import base64
        for line in out.splitlines():
            p = line.strip().split(" ")
            if len(p) == 3 and p[0] == "H":
                res[base64.b64decode(p[2]).decode("utf-8")] = p[1].lower()
        if code != 0:
            raise RuntimeError(f"hashing {root} failed: {err}")
        return res

    # ---- disks (USB storage, hot-pluggable) ----

    def attach(self, ident, image, sector=512, phys=None, removable=False, readonly=False, serial=None, nbd=None, nvme=False):
        """Hot-plugs an image as a USB disk; nbd: a CacheDisk to use instead of the image file;
        nvme: an NVMe disk on a PCIe hotplug port instead (Windows doesn't send TRIM to USB
        bulk-only disks, and QEMU's UAS device doesn't enumerate in this guest)."""
        if any(n.get("node-name") == "n" + ident for n in qmp("query-named-block-nodes", flat=True)):
            self.detach(ident)           # left behind by an interrupted run
        q = QMP()
        try:
            if nbd:
                f = {"driver": "nbd", "server": {"type": "unix", "path": nbd.sock}, "export": "disk"}
            else:
                f = {"driver": "file", "filename": image, "aio": "threads"}
            q.cmd("blockdev-add", **{"driver": "raw", "node-name": "n" + ident, "read-only": readonly, "discard": "unmap",
                                      "file": f, "cache": {"direct": False}})
            common = dict(serial=serial or ("WL" + ident.upper())[:20], logical_block_size=sector, physical_block_size=phys or sector,
                          **({"write-cache": "on"} if nbd else {}))
            if nvme:
                port = next((b for b in ("rp1", "rp2") if b not in self.nvme_ports.values()), None)
                if port is None:
                    raise RuntimeError("no free PCIe hotplug port")
                q.cmd("device_add", driver="nvme", id="d" + ident, drive="n" + ident, bus=port, serial=common["serial"],
                      logical_block_size=sector, physical_block_size=phys or sector)
            else:
                q.cmd("device_add", driver="usb-storage", id="d" + ident, drive="n" + ident, bus="xhci.0", removable=removable, **common)
        finally:
            q.close()
        self.usb[ident] = image
        self.usb_args[ident] = (image, dict(sector=sector, phys=phys, removable=removable, readonly=readonly, serial=serial, nbd=nbd,
                                            nvme=nvme))
        if nvme:
            self.nvme_ports[ident] = port

    def detach(self, ident, wait=30):
        """Unplugs a USB disk (a surprise removal for the guest) and releases the image."""
        q = QMP()
        try:
            try:
                q.cmd("device_del", id="d" + ident)
            except RuntimeError as e:
                if "not found" not in str(e):
                    raise
            deadline = time.time() + wait
            while time.time() < deadline:
                devs = q.cmd("qom-list", path="/machine/peripheral")
                if not any(d["name"] == "d" + ident for d in devs):
                    break
                time.sleep(0.5)
            for attempt in range(10):
                try:
                    q.cmd("blockdev-del", **{"node-name": "n" + ident})
                    break
                except RuntimeError as e:
                    if "Failed to find node" in str(e):
                        break
                    if attempt == 9:
                        raise
                    time.sleep(1)
        finally:
            q.close()
        self.usb.pop(ident, None)
        self.usb_args.pop(ident, None)
        self.nvme_ports.pop(ident, None)

    def detach_all(self):
        """Unplugs every test disk, including ones left behind by an earlier, interrupted run."""
        idents = set(self.usb)
        devs = qmp("qom-list", path="/machine/peripheral")
        idents |= {d["name"][1:] for d in devs if d["name"].startswith("d") and d.get("type", "").startswith(("child<usb-storage", "child<nvme"))}
        idents |= {n["node-name"][1:] for n in qmp("query-named-block-nodes", flat=True)
                   if n.get("node-name", "").startswith("n") and n.get("drv") == "raw"}
        for ident in sorted(idents):
            self.detach(ident)
        self.usb.clear()
        self.usb_args.clear()

    def blockstats(self, ident):
        """I/O counters of a hot-plugged disk (flush_operations, unmap_operations, ...)."""
        for d in qmp("query-blockstats"):
            qdev = d.get("qdev", "")
            if f"/d{ident}/" in qdev or qdev.endswith(f"/d{ident}") or qdev == "d" + ident or d.get("device") == "n" + ident:
                return d["stats"]
        for d in qmp("query-blockstats", **{"query-nodes": True}):
            if d.get("node-name") == "n" + ident:
                return d["stats"]
        return None

    def wait_disk(self, serial, timeout=60):
        """Waits for a USB disk to show up; returns its disk number."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            code, out, _ = self.ps(f"(Get-Disk | Where-Object {{ $_.SerialNumber -like '*{serial}*' }} | Select-Object -First 1).Number",
                                   timeout=60)
            out = out.strip()
            if out.isdigit():
                return int(out)
            time.sleep(2)
        raise RuntimeError(f"disk {serial} didn't appear in the guest")

    def enable_write_cache(self, serial):
        """Windows turns the device write cache off on USB disks ("quick removal"). This sets
        the "better performance" policy for the disk and restarts it, so writes really sit in
        the (CacheDisk) cache until flushed."""
        code, out, err = self.ps(
            f"$d = Get-PnpDevice -Class DiskDrive -PresentOnly | Where-Object {{ $_.InstanceId -like '*{serial}*' }} | Select-Object -First 1\n"
            "if (-not $d) { throw 'disk not found' }\n"
            "$k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\' + $d.InstanceId + '\\Device Parameters\\Disk'\n"
            "New-Item -Path $k -Force | Out-Null\n"
            "Set-ItemProperty -Path $k -Name UserWriteCacheSetting -Value 1 -Type DWord\n"
            "Set-ItemProperty -Path $k -Name CacheIsPowerProtected -Value 0 -Type DWord\n"
            "pnputil /restart-device \"$($d.InstanceId)\" | Out-Null\n"
            "Start-Sleep 3\n"
            f"Get-PhysicalDisk | Where-Object SerialNumber -like '*{serial}*' | Get-StorageAdvancedProperty | "
            "ForEach-Object { 'CACHE=' + $_.IsDeviceCacheEnabled }", timeout=120)
        if "CACHE=True" not in out:
            raise RuntimeError(f"couldn't enable the write cache on {serial}: {out} {err}")

    def wait_disk_gone(self, serial, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            code, out, _ = self.ps(f"(Get-Disk | Where-Object {{ $_.SerialNumber -like '*{serial}*' }}).Number", timeout=60)
            if not out.strip():
                return
            time.sleep(2)

    # ---- diagnostics ----

    def bugchecks(self):
        """Lists crash dumps (minidumps / MEMORY.DMP) in the guest."""
        code, out, _ = self.ps("Get-ChildItem C:\\Windows\\Minidump\\*.dmp, C:\\Windows\\MEMORY.DMP -ErrorAction SilentlyContinue | "
                               "ForEach-Object { $_.FullName + ' ' + $_.LastWriteTime.ToString('s') }", timeout=60)
        return [l.strip() for l in out.splitlines() if l.strip()]

    def analyze_dump(self, path):
        cdb = r"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"
        code, out, _ = self.ps(f"& '{cdb}' -z '{path}' -c '!analyze -v; q' 2>&1 | Select-Object -Last 120", timeout=900)
        return out

    def deploy(self):
        """Copies the current build into the guest and (re)installs the driver."""
        files = [os.path.join(d, f) for d in (DIST, TOOLS) for f in sorted(os.listdir(d)) if f.endswith((".exe", ".sys"))]
        # Defender's machine-learning heuristics take freshly built test tools for malware
        # (blktest.exe as Trojan:Win32/Bearfoos.A!ml) and delete them mid-run. Only the tool
        # folders are excluded; the volumes under test stay scanned (IfsTest's Virus group
        # relies on that).
        # The development build (test-signed, no reputation) gets flagged too: winluks.sys where
        # "winluks install" puts it, and winluks.exe.
        self.ps("Add-MpPreference -ExclusionPath 'C:\\winluks','C:\\fstests','C:\\ifstest','C:\\hlkstorage',"
                "'C:\\Windows\\System32\\drivers\\winluks.sys' "
                "-ExclusionProcess 'winluks.exe','blktest.exe','fsx.exe','ejector.exe' -ErrorAction SilentlyContinue; "
                "Remove-MpThreat -ErrorAction SilentlyContinue", timeout=120)
        self.push(files)
        self.winluks("close --all --force", timeout=120)
        self.winluks("uninstall", timeout=120)
        rc, out = self.winluks("install", timeout=120)
        if rc != 0 or "self-test passed" not in out:
            raise RuntimeError(f"driver install failed: {out}")
        return out

    def volume_number(self, out):
        m = re.search(r"\(volume (\d+)", out)
        if not m:
            raise RuntimeError(f"no volume number in: {out}")
        return int(m.group(1))

    def driver_log(self):
        rc, out = self.winluks("log", timeout=60)
        return out
