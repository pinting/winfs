#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
"""Builds LUKS test images with the real cryptsetup (no device-mapper needed:
luksFormat/luksAddKey/luksDump work on plain files) plus synthesized edge
cases, and writes a manifest for luks_user_test.

Each "ok" image also gets a known plaintext encrypted into the start of its
payload by an independent implementation (python-cryptography / OpenSSL,
following dm-crypt's IV rules), so the test can check the whole path from
passphrase to plaintext.

Usage: gen_luks_images.py <outdir>
Manifest line: key=value pairs separated by spaces (values hex where binary)."""

import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FAST_ARGON = ["--pbkdf-memory", "32768", "--pbkdf-force-iterations", "4", "--pbkdf-parallel", "2"]
FAST_PBKDF2 = ["--pbkdf-force-iterations", "1000"]
PT_LEN = 256 * 1024


def run(cmd, inp=None):
    r = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {r.stderr.decode()}")
    return r.stdout.decode()


def make_image(path, size_mb=40):
    if os.path.exists(path):
        os.unlink(path)
    with open(path, "wb") as f:
        f.truncate(size_mb * 1024 * 1024)


def luks_format(path, pw, args):
    run(["cryptsetup", "luksFormat", "--batch-mode", "--key-file", "-"] + args + [path], pw)


def add_key(path, oldpw, newpw, args):
    # cryptsetup reads the existing passphrase from --key-file and the new one from the positional file
    newf = path + ".newkey"
    with open(newf, "wb") as f:
        f.write(newpw)
    try:
        run(["cryptsetup", "luksAddKey", "--batch-mode", "--key-file", "-"] + args + [path, newf], oldpw)
    finally:
        os.unlink(newf)


def volume_key(path, pw):
    out = run(["cryptsetup", "luksDump", "--dump-volume-key", "--batch-mode", "--key-file", "-", path], pw)
    m = re.search(r"(?:MK|Volume key) dump:\s*((?:[0-9a-f]{2}\s+)+)", out)
    return bytes.fromhex("".join(m.group(1).split()))


def dump_json(path):
    out = run(["cryptsetup", "luksDump", "--dump-json-metadata", path])
    return json.loads(out)


def iv_block(iv):
    return (iv & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + bytes(8)


def enc_sector(spec, key, iv, data):
    mode = spec.split("-", 1)[1]
    if mode.startswith("xts-"):
        if mode == "xts-plain":
            iv &= 0xFFFFFFFF
        e = Cipher(algorithms.AES(key), modes.XTS(iv_block(iv))).encryptor()
    elif mode == "cbc-essiv:sha256":
        salt = hashlib.sha256(key).digest()
        ie = Cipher(algorithms.AES(salt), modes.ECB()).encryptor()
        e = Cipher(algorithms.AES(key), modes.CBC(ie.update(iv_block(iv)))).encryptor()
    elif mode in ("cbc-plain64", "cbc-plain"):
        if mode == "cbc-plain":
            iv &= 0xFFFFFFFF
        e = Cipher(algorithms.AES(key), modes.CBC(iv_block(iv))).encryptor()
    else:
        raise ValueError(spec)
    return e.update(data) + e.finalize()


def write_payload(path, spec, key, sector, offset, iv_tweak, seed):
    pt = hashlib.shake_256(seed.encode()).digest(PT_LEN)
    ct = b""
    for i in range(0, PT_LEN, sector):
        ct += enc_sector(spec, key, (i >> 9) + iv_tweak, pt[i:i + sector])
    with open(path, "r+b") as f:
        f.seek(offset)
        f.write(ct)
    return hashlib.sha256(pt).hexdigest()


# ---- LUKS2 header rewriting -------------------------------------------------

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


# ---- test cases --------------------------------------------------------------

def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    manifest = []

    def add(name, expect, pw, **kw):
        line = {"file": os.path.join(out, name), "expect": expect, "pass": pw.hex()}
        line.update({k: str(v) for k, v in kw.items()})
        manifest.append(" ".join(f"{k}={v}" for k, v in line.items()))

    def ok_image(name, pw, fmt_args, seed=None, check_payload=True, extra_pw=None, **kw):
        p = os.path.join(out, name)
        make_image(p)
        luks_format(p, pw, fmt_args)
        if extra_pw:
            for epw, eargs in extra_pw:
                add_key(p, pw, epw, eargs)
        js = None
        key = volume_key(p, pw)
        info = {}
        if b"LUKS\xba\xbe\x00\x02" == open(p, "rb").read(8):
            js = dump_json(p)
            seg = js["segments"]["0"]
            info = dict(version=2, cipher=seg["encryption"], sector=seg["sector_size"],
                        offset=int(seg["offset"]), ivtweak=int(seg["iv_tweak"]))
        else:
            h = open(p, "rb").read(592)
            spec = h[8:40].split(b"\0")[0].decode() + "-" + h[40:72].split(b"\0")[0].decode()
            info = dict(version=1, cipher=spec, sector=512, offset=struct.unpack(">I", h[104:108])[0] * 512, ivtweak=0)
        if check_payload:
            info["ptsha"] = write_payload(p, info["cipher"], key, info["sector"], info["offset"], info["ivtweak"], seed or name)
            info["ptlen"] = PT_LEN
        add(name, "ok", pw, key=key.hex(), **info, **kw)
        return p, key, info

    pw = b"correct horse battery staple"

    # LUKS2 defaults-like, with each KDF
    ok_image("l2_argon2id_xts512_4k.img", pw, ["--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "512",
             "--sector-size", "4096", "--pbkdf", "argon2id"] + FAST_ARGON)
    ok_image("l2_argon2i_xts256_512.img", pw, ["--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "256",
             "--sector-size", "512", "--pbkdf", "argon2i"] + FAST_ARGON)
    ok_image("l2_pbkdf2_sha256_cbcessiv.img", pw, ["--type", "luks2", "--cipher", "aes-cbc-essiv:sha256", "--key-size", "256",
             "--sector-size", "512", "--pbkdf", "pbkdf2", "--hash", "sha256"] + FAST_PBKDF2)
    ok_image("l2_pbkdf2_sha512_cbcplain64_4k.img", pw, ["--type", "luks2", "--cipher", "aes-cbc-plain64", "--key-size", "128",
             "--sector-size", "4096", "--pbkdf", "pbkdf2", "--hash", "sha512"] + FAST_PBKDF2)
    ok_image("l2_pbkdf2_sha1_xts.img", pw, ["--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "512",
             "--sector-size", "2048", "--pbkdf", "pbkdf2", "--hash", "sha1"] + FAST_PBKDF2)
    ok_image("l2_xts512_1k.img", pw, ["--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "512",
             "--sector-size", "1024", "--pbkdf", "argon2id"] + FAST_ARGON)
    ok_image("l2_bigmeta.img", pw, ["--type", "luks2", "--luks2-metadata-size", "256k", "--luks2-keyslots-size", "4m",
             "--pbkdf", "argon2id", "--label", "BigMeta"] + FAST_ARGON, label="BigMeta")
    ok_image("l2_offset.img", pw, ["--type", "luks2", "--offset", "65536", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    ok_image("l2_unicode_pass.img", "pässwörd ✓".encode(), ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    ok_image("l2_empty_label_long_pass.img", b"x" * 512, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)

    # multiple keyslots: second passphrase opens too, wrong one doesn't
    p, key, info = ok_image("l2_multikey.img", pw, ["--type", "luks2", "--pbkdf", "argon2id"] + FAST_ARGON,
                            extra_pw=[(b"second", ["--pbkdf", "pbkdf2"] + FAST_PBKDF2), (b"third", FAST_ARGON)])
    add("l2_multikey.img", "ok", b"second", key=key.hex(), slot_used=1, **{k: v for k, v in info.items() if k in ("version",)})
    add("l2_multikey.img", "ok", b"third", key=key.hex(), slot_used=2, version=2)
    add("l2_multikey.img", "ok", b"third", key=key.hex(), slot=2, slot_used=2, version=2)
    add("l2_multikey.img", "nokey", b"third", slot=0)
    add("l2_multikey.img", "nokey", b"wrong")
    add("l2_multikey.img", "nokey", pw + b"\n")  # newline is part of the passphrase
    add("l2_multikey.img", "nokey", b"")

    # priority 0 ("ignore") slots are skipped unless chosen explicitly; priority 2 slots go first
    p, key, info = ok_image("l2_priority.img", pw, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2,
                            extra_pw=[(b"second", ["--pbkdf", "pbkdf2"] + FAST_PBKDF2)])

    def prio(js):
        js["keyslots"]["0"]["priority"] = 0
        js["keyslots"]["1"]["priority"] = 2
    rewrite_json(p, prio)
    manifest.pop()
    add("l2_priority.img", "nokey", pw)
    add("l2_priority.img", "ok", pw, slot=0, key=key.hex(), slot_used=0, version=2, ptsha=info["ptsha"], ptlen=PT_LEN,
        cipher=info["cipher"], sector=info["sector"], offset=info["offset"], ivtweak=0)
    add("l2_priority.img", "ok", b"second", key=key.hex(), slot_used=1, version=2)

    # tokens of unknown types (e.g. systemd-tpm2) are ignored
    p, key, info = ok_image("l2_token.img", pw, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    tok = os.path.join(out, "token.json")
    with open(tok, "w") as f:
        json.dump({"type": "systemd-tpm2", "keyslots": ["0"], "tpm2-blob": "AAAA", "tpm2-pcrs": [7],
                   "tpm2-policy-hash": "00", "tpm2_pcrlock": False, "x": 1.5e3}, f)
    run(["cryptsetup", "token", "import", "--json-file", tok, p])
    os.unlink(tok)

    # LUKS1
    ok_image("l1_xts_sha256.img", pw, ["--type", "luks1", "--cipher", "aes-xts-plain64", "--key-size", "512", "--hash", "sha256"] + FAST_PBKDF2)
    ok_image("l1_cbcessiv_sha1.img", pw, ["--type", "luks1", "--cipher", "aes-cbc-essiv:sha256", "--key-size", "256", "--hash", "sha1"] + FAST_PBKDF2)
    ok_image("l1_cbcplain64_sha512.img", pw, ["--type", "luks1", "--cipher", "aes-cbc-plain64", "--key-size", "192", "--hash", "sha512"] + FAST_PBKDF2)
    ok_image("l1_xtsplain.img", pw, ["--type", "luks1", "--cipher", "aes-xts-plain", "--key-size", "256", "--hash", "sha256"] + FAST_PBKDF2)
    p, key, info = ok_image("l1_multikey.img", pw, ["--type", "luks1", "--hash", "sha256"] + FAST_PBKDF2,
                            extra_pw=[(b"second", FAST_PBKDF2)])
    add("l1_multikey.img", "ok", b"second", key=key.hex(), slot_used=1, version=1)
    add("l1_multikey.img", "nokey", b"wrong")

    # unsupported ciphers / features
    # (the container kernel has no serpent/twofish, so these are made by editing AES headers)
    p = os.path.join(out, "l2_serpent.img")
    make_image(p)
    luks_format(p, pw, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    rewrite_json(p, lambda js: js["segments"]["0"].__setitem__("encryption", "serpent-xts-plain64"))
    add("l2_serpent.img", "unsupported", pw)

    p = os.path.join(out, "l1_twofish.img")
    make_image(p)
    luks_format(p, pw, ["--type", "luks1", "--cipher", "aes-cbc-essiv:sha256", "--key-size", "256"] + FAST_PBKDF2)
    with open(p, "r+b") as f:
        f.seek(8)
        f.write(b"twofish".ljust(32, b"\0"))
    add("l1_twofish.img", "unsupported", pw)

    p = os.path.join(out, "l1_ripemd.img")
    make_image(p)
    luks_format(p, pw, ["--type", "luks1", "--hash", "sha256"] + FAST_PBKDF2)
    with open(p, "r+b") as f:
        f.seek(72)
        f.write(b"ripemd160".ljust(32, b"\0"))
    add("l1_ripemd.img", "unsupported", pw)

    p = os.path.join(out, "l1_bad_slot_state.img")
    make_image(p)
    luks_format(p, pw, ["--type", "luks1", "--hash", "sha256"] + FAST_PBKDF2)
    with open(p, "r+b") as f:
        f.seek(208 + 48)
        f.write(struct.pack(">I", 0x12345678))
    add("l1_bad_slot_state.img", "format", pw)

    def synth(name, fn=None, expect="unsupported", raw=None, **kw):
        p = os.path.join(out, name)
        make_image(p)
        luks_format(p, pw, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
        key = volume_key(p, pw)
        rewrite_json(p, fn, raw=raw)
        add(name, expect, pw, **({"key": key.hex()} if expect == "ok" else {}), **kw)
        return p, key

    synth("l2_reencrypt_req.img", lambda js: js["config"].__setitem__("requirements", {"mandatory": ["online-reencrypt-v2"]}))
    synth("l2_integrity.img", lambda js: js["segments"]["0"].__setitem__("integrity",
          {"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none"}))
    synth("l2_integrity_none.img", lambda js: js["segments"]["0"].__setitem__("integrity",
          {"type": "none", "journal_encryption": "none", "journal_integrity": "none"}), expect="ok", version=2)

    def two_segments(js):
        s = dict(js["segments"]["0"])
        js["segments"]["0"]["size"] = "1048576"
        s["offset"] = str(int(s["offset"]) + 1048576)
        js["segments"]["1"] = s
    synth("l2_two_segments.img", two_segments)
    synth("l2_unknown_kdf.img", lambda js: js["keyslots"]["0"]["kdf"].__setitem__("type", "scrypt"), expect="nokey")
    synth("l2_bad_iv_tweak.img", lambda js: (js["segments"]["0"].__setitem__("sector_size", 4096),
                                             js["segments"]["0"].__setitem__("iv_tweak", "1")), expect="format")
    synth("l2_bad_offset.img", lambda js: js["segments"]["0"].__setitem__("offset", "4096"), expect="format")
    synth("l2_area_oob.img", lambda js: js["keyslots"]["0"]["area"].__setitem__("offset", "999999999999"), expect="format")
    synth("l2_json_dupkey.img", raw=b'{"config":{"json_size":"12288","json_size":"12288"}}', expect="format")
    synth("l2_json_garbage.img", raw=b'{"config":', expect="format")
    synth("l2_json_deep.img", raw=b"[" * 40 + b"]" * 40, expect="format")

    # iv_tweak is honoured (in 512-byte units, even with 4K sectors)
    p = os.path.join(out, "l2_iv_tweak.img")
    make_image(p)
    luks_format(p, pw, ["--type", "luks2", "--sector-size", "4096", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    key = volume_key(p, pw)
    rewrite_json(p, lambda js: js["segments"]["0"].__setitem__("iv_tweak", "2048"))
    js = dump_json(p)
    off = int(js["segments"]["0"]["offset"])
    sha = write_payload(p, "aes-xts-plain64", key, 4096, off, 2048, "tweak")
    add("l2_iv_tweak.img", "ok", pw, key=key.hex(), version=2, cipher="aes-xts-plain64", sector=4096, offset=off,
        ivtweak=2048, ptsha=sha, ptlen=PT_LEN)

    # header redundancy
    p, key, info = ok_image("l2_primary_corrupt.img", pw, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    corrupt(p, 4096 + 10)  # JSON area of the primary: checksum fails, secondary must be used
    p, key, info = ok_image("l2_primary_magic_gone.img", pw, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    corrupt(p, 0, 6)
    p, key, info = ok_image("l2_secondary_corrupt.img", pw, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    corrupt(p, 16384 + 4096 + 10)

    p = os.path.join(out, "l2_both_corrupt.img")
    make_image(p)
    luks_format(p, pw, ["--type", "luks2", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    corrupt(p, 4096 + 10)
    corrupt(p, 16384 + 4096 + 10)
    add("l2_both_corrupt.img", "format", pw)

    # newer secondary (interrupted update) wins
    p, key, info = ok_image("l2_newer_secondary.img", pw, ["--type", "luks2", "--label", "old", "--pbkdf", "pbkdf2"] + FAST_PBKDF2)
    rewrite_json(p, None, which=("secondary",), seq_bump=5, label="new")
    manifest[-1] += " label=new"

    # not LUKS at all
    p = os.path.join(out, "zero.img")
    make_image(p, 1)
    add("zero.img", "format", pw)

    with open(os.path.join(out, "manifest.txt"), "w") as f:
        f.write("\n".join(manifest) + "\n")

    print(f"{len(manifest)} test cases written to {out}/manifest.txt")


if __name__ == "__main__":
    main()
