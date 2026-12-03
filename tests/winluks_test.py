#!/usr/bin/python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
"""WinLUKS integration tests (make test-winluks).

Runs in the Windows 11 VM (vm/) against containers made on the host by
cryptsetup; every result is checked by independent tools on the host (see
winluks_testlib.py). Disks are hot-plugged as USB storage, some through
nbd_cache_server.py, a disk with a volatile write cache that really loses unflushed
writes on a simulated power cut.

usage: winluks_test.py [--only T1,T5] [--skip T16] [--list] [--no-deploy] [--keep-going]
                       [--verifier] [--seed N]

--verifier runs the suite (minus the power-cut and reboot tests) with Driver Verifier
enabled on winluks.sys, then a low-resources simulation pass.
"""

import argparse
import json
import os
import re
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from winluks_testlib import *  # noqa: E402,F403

PW = "correct horse battery 7"
FAST_KDF = ["--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"]
TREE_GUEST = r"C:\wltree"
RESULTS = os.path.join(WORK, "results.json")


def luks2(cipher="aes-xts-plain64", key=512, sector=4096, kdf=None, extra=()):
    return (["--type", "luks2", "--cipher", cipher, "--key-size", str(key), "--sector-size", str(sector), "--hash", "sha256"] +
            (kdf if kdf is not None else FAST_KDF) + list(extra))


def luks1(cipher="aes-xts-plain64", key=512, hash="sha256", extra=()):
    return ["--type", "luks1", "--cipher", cipher, "--key-size", str(key), "--hash", hash, "--pbkdf-force-iterations", "1000"] + list(extra)


class Fail(Exception):
    pass


def expect(cond, msg):
    if not cond:
        raise Fail(msg)


TESTS = []


def test(name, title, reboots=False, verifier=True):
    def reg(fn):
        TESTS.append({"name": name, "title": title, "fn": fn, "reboots": reboots, "verifier": verifier})
        return fn
    return reg


# Writes out modified pages and drops the standby list (what "winluks uninstall" does when the stop is pending)
PURGE_STANDBY_PS = r"""
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class WlPurge {
  [DllImport("ntdll.dll")] public static extern int NtSetSystemInformation(int c, ref int i, int l);
  [DllImport("ntdll.dll")] public static extern int RtlAdjustPrivilege(int p, bool e, bool t, out bool w);
}
'@
$wasOn = $false
[WlPurge]::RtlAdjustPrivilege(13, $true, $false, [ref]$wasOn) | Out-Null
$c = 3; [WlPurge]::NtSetSystemInformation(80, [ref]$c, 4) | Out-Null
$c = 4; [WlPurge]::NtSetSystemInformation(80, [ref]$c, 4) | Out-Null
"""


# ---------------------------------------------------------------------------
# Test context
# ---------------------------------------------------------------------------

LOG_RESIZE = "CHKDSK is adjusting the size of the log file."
CHKDSK_NORMAL = [
    r"^The type of the file system is NTFS\.$", r"^The specified object was not found\.$",
    r"^The shadow copy provider had an unexpected error while trying to process the specified operation\.$",   # no VSS on our volumes
    r"^Volume label is ",
    r"^WARNING!  /F parameter not specified\.$", r"^Running CHKDSK in read-only mode\.$",
    r"^Stage \d: Examining (basic file system structure|file name linkage|security descriptors) \.\.\.$",
    r"^\d+ (file records|large file records|bad file records|index entries|unindexed files|reparse records|data files) "
    r"(processed|scanned|recovered to lost and found)\.$",
    r"^(File|Index|Security descriptor) verification completed\.$",
    r"^\d+ (unindexed files recovered to (lost and found|original directory))\.$",
    re.escape(LOG_RESIZE), r"^Windows has checked the file system and found problems\.$",
    r"^Please run chkdsk /scan to find the problems and queue them for repair\.$",
    r"^\d+ KB (total disk space|in \d+ files|in \d+ indexes|in bad sectors|in use by the system|occupied by the log file|available on disk)\.$",
    r"^\d+ bytes in each allocation unit\.$", r"^\d+ (total )?allocation units (on disk|available on disk)\.$",
    r"^Total duration: ", r"^CHKDSK_RC=3$",
]


class Ctx:
    driver_log_text = ""

    def __init__(self, vm, seed):
        self.vm = vm
        self.seed = seed
        self.protected = []     # (description, image, offset, length, sha256)
        self.cache_disks = []
        self.letters = iter("PQRSTUVWXY")

    # ---- images ----

    def container(self, name, fmt, payload, plain=None, pw=PW, data_offset=DATA_OFFSET):
        return Container(name, os.path.join(WORK, name + ".luks"), pw.encode(), fmt, payload, data_offset).create(plain)

    def ntfs_container(self, name, fmt, payload, files=None, sector=None, label=None):
        """A container holding an NTFS made by mkntfs (with the container's sector size)."""
        sec = sector or (512 if "luks1" in fmt else int(fmt[fmt.index("--sector-size") + 1]))
        plain = os.path.join(WORK, name + "_plain.img")
        mkntfs(plain, payload, label or name[:20].upper(), sector=sec, files=files)
        c = self.container(name, fmt, payload, plain)
        os.unlink(plain)
        return c

    def pattern_container(self, name, fmt, payload, seed):
        plain = os.path.join(WORK, name + "_plain.img")
        write_pattern_image(plain, payload, seed)
        c = self.container(name, fmt, payload, plain)
        os.unlink(plain)
        return c

    def protect(self, desc, image, offset=0, length=DATA_OFFSET):
        """The header area must be byte-for-byte unchanged when the test ends."""
        self.protected.append((desc, image, offset, length, region_sha256(image, offset, length)))

    def explorer_on(self, letter, folder):
        """Opens an Explorer window on the desktop showing letter:\\folder (a new folder each
        time: Explorer only reactivates a window already showing the same path) and waits
        until Explorer holds handles on the drive; returns how many."""
        vm = self.vm
        vm.ps(f"New-Item -ItemType Directory {letter}:\\{folder} -Force | Out-Null", timeout=60)
        vm.run_interactive(f"explorer.exe {letter}:\\{folder}", wait=False)
        held, out = 0, ""
        for _ in range(10):
            time.sleep(3)
            code, out, _ = vm.ps(f"& {GUEST_DIR}\\fsx.exe handles explorer.exe {letter}:", timeout=120)
            m = re.search(r"HANDLES (\d+)", out)
            held = int(m.group(1)) if m else 0
            if held:
                break
        expect(held > 0, f"Explorer holds no handle on {letter}: (the test would prove nothing):\n{out}")
        log(f"Explorer holds {held} handle(s) on {letter}:")
        return held

    def explorer_handles(self, letter):
        code, out, _ = self.vm.ps(f"& {GUEST_DIR}\\fsx.exe handles explorer.exe {letter}:", timeout=120)
        m = re.search(r"HANDLES (\d+)", out)
        return int(m.group(1)) if m else -1

    def rewrite_header(self, path, fn):
        """Checks a protected image's header, rewrites its LUKS2 JSON with fn, and protects the new header."""
        for e in [e for e in self.protected if e[1] == path]:
            self.protected.remove(e)
            expect(region_sha256(path, e[2], e[3]) == e[4], f"LUKS header changed: {e[0]}")
            rewrite_json(path, fn)
            self.protect(e[0] + " (rewritten)", path, e[2], e[3])

    def done_with(self, path):
        """Checks the header of a protected image, then deletes the image."""
        for e in [e for e in self.protected if e[1] == path]:
            self.protected.remove(e)
            expect(region_sha256(path, e[2], e[3]) == e[4], f"LUKS header changed: {e[0]}")
        os.unlink(path)

    # ---- guest ----

    def attach(self, ident, image, **kw):
        serial = "WL" + ident.upper()
        self.vm.attach(ident, image, serial=serial, **kw)
        n = self.vm.wait_disk(serial)
        if kw.get("nbd"):
            self.vm.enable_write_cache(serial)
            n = self.vm.wait_disk(serial)
        return n

    def cache_disk(self, ident, image, atom=4096):
        cd = CacheDisk(ident, image, atom)
        self.cache_disks.append(cd)
        return cd

    def open(self, dev, pw=PW, args="", expect_rc=0):
        rc, out = self.vm.winluks(f"open {dev} {args}", passphrase=pw, timeout=600)
        expect(rc == expect_rc, f"open {dev} {args}: exit code {rc}, expected {expect_rc}:\n{out}")
        if rc != 0:
            return None, None, out
        vol = self.vm.volume_number(out)
        m = re.search(r" as ([A-Z]):", out)
        return vol, (m.group(1) if m else None), out

    def close(self, target, force=False, expect_rc=0):
        rc, out = self.vm.winluks(f"close {target}" + (" --force" if force else ""), timeout=600)
        expect(rc == expect_rc, f"close {target}: exit code {rc}, expected {expect_rc}:\n{out}")
        return out

    def letter(self):
        return next(self.letters)

    def sha(self, path):
        code, out, err = self.vm.ps(
            f"$f = [IO.File]::Open('{path}', 'Open', 'Read', 'ReadWrite, Delete')\n"
            "try { $h = [Security.Cryptography.SHA256]::Create().ComputeHash($f); -join ($h | ForEach-Object { $_.ToString('x2') }) }"
            " finally { $f.Close() }", timeout=600)
        expect(code == 0, f"hashing {path} failed: {err}")
        return out.strip()

    def chkdsk(self, letter):
        code, out, err = self.vm.ps(f"chkdsk {letter}: 2>&1 | Out-String -Width 200; \"CHKDSK_RC=$LASTEXITCODE\"", timeout=1800)
        m = re.search(r"CHKDSK_RC=(\d+)", out)
        ok = m is not None and m.group(1) == "0" and "found no problems" in out
        out = "\n".join(l.rstrip() for l in out.replace("\r", "\n").split("\n")
                        if l.strip() and not l.lstrip().startswith(("Progress:", "Phase duration")))
        if not ok and m is not None and m.group(1) == "3" and LOG_RESIZE in out:
            # mkntfs (ntfs-3g) makes a smaller $LogFile than Windows wants; read-only chkdsk reports
            # the resize it would do as a problem. Accept it only if every other line is a normal one.
            odd = [l for l in out.split("\n") if not any(re.search(p, l.strip()) for p in CHKDSK_NORMAL)]
            if not odd:
                log(f"chkdsk {letter}: only the $LogFile size differs (an ntfs-3g-made volume); accepted")
                ok = True
            else:
                out += "\n(unexpected lines: " + repr(odd[:10]) + ")"
        return ok, out

    def expect_chkdsk(self, letter):
        ok, out = self.chkdsk(letter)
        expect(ok, f"chkdsk {letter}: reported problems:\n{out[-3000:]}")

    def status(self):
        rc, out = self.vm.winluks("status", timeout=120)
        return out

    def copy_tree(self, letter, sub="tree"):
        code, out, err = self.vm.ps(f"robocopy {TREE_GUEST} {letter}:\\{sub} /E /R:0 /W:0 /NFL /NDL /NJH /NP; \"RC=$LASTEXITCODE\"",
                                    timeout=1800)
        m = re.search(r"RC=(\d+)", out)
        expect(m and int(m.group(1)) < 8, f"robocopy to {letter}: failed:\n{out[-2000:]}")

    def spawn_tool(self, cmd, out_file):
        return self.vm.spawn(f"cmd /c {cmd} > {out_file} 2>&1")

    def wait_pids(self, pids, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if not any(self.vm.alive(p) for p in pids):
                return
            time.sleep(5)
        raise Fail(f"processes {pids} still running after {timeout} s")

    def guest_text(self, path):
        code, out, _ = self.vm.ps(f"Get-Content -Raw -LiteralPath '{path}' -ErrorAction SilentlyContinue", timeout=120)
        return out

    def ack_count(self, path):
        text = self.guest_text(path)
        acked = [int(l.split()[1]) for l in text.splitlines() if l.startswith("E ") and len(l.split()) == 2]
        return acked[-1] if acked else 0, text

    def blk(self, vol, seed, epochs, ios, threads, max_sectors, trims=0, ack="-", map_out="-", flags="--verify-start --verify-end",
            timeout=3600):
        dev = f"\\\\?\\GLOBALROOT\\Device\\WinLuksVolume{vol}"
        code, out, err = self.vm.ps(f"& {GUEST_DIR}\\blktest.exe run '{dev}' {seed} {epochs} {ios} {threads} {max_sectors} {trims} "
                                    f"{ack} {map_out} {flags}; \"RC=$LASTEXITCODE\"", timeout=timeout)
        # PowerShell's own errors (blktest not started at all) go to stderr: keep them with the output
        return out + (f"\nSTDERR: {err.strip()[-2000:]}" if err.strip() and "RC=0" not in out else "")

    # ---- cleanup ----

    def cleanup(self):
        problems = []
        try:
            self.vm.winluks("close --all --force", timeout=300)
        except Exception as e:
            problems.append(f"close --all failed: {e}")
        try:
            self.vm.detach_all()
        except Exception as e:
            problems.append(f"detaching failed: {e}")
        try:
            self.driver_log_text = self.vm.driver_log()
        except Exception as e:
            self.driver_log_text = f"(couldn't read the driver log: {e})"
        try:
            # every test must leave nothing behind: the idle driver unloads (a leaked device
            # object, e.g. a file system still mounted on a closed volume, keeps it in STOP_PENDING).
            # Pages the memory manager still caches for files of a closed volume hold its device
            # object too (harmless, and "winluks uninstall" releases them the same way): drop the
            # standby list before calling it a leak.
            wait = ("for ($i = 0; $i -lt 15; $i++) { $s = (sc.exe query winluks | Select-String STATE); "
                    "if ($s -match 'STOPPED') { break }; Start-Sleep 1 }; \"DRIVER_STATE: $s\"")
            code, out, _ = self.vm.ps("sc.exe stop winluks | Out-Null; " + wait, timeout=120)
            if "STOPPED" not in out:
                code, out, _ = self.vm.ps(PURGE_STANDBY_PS + wait, timeout=120)
                if "STOPPED" in out:
                    log("the driver unloaded once the standby list was purged (cached pages of a closed volume)")
            if "STOPPED" not in out:
                problems.append(f"the idle driver didn't unload (leaked device object?): {out.strip()}")
        except Exception as e:
            problems.append(f"stopping the driver failed: {e}")
        for cd in self.cache_disks:
            cd.stop()
        for desc, image, off, ln, h in self.protected:
            if region_sha256(image, off, ln) != h:
                problems.append(f"LUKS header changed: {desc}")
        return problems


def host_verify_blk(c, seed, size, sector, ios, max_sectors, trims, epochs, map_text=None):
    """Decrypts with cryptsetup and checks the payload against the replayed schedule."""
    out = os.path.join(WORK, c.name + "_dec.img")
    c.decrypt_to(out)
    sch = BlkSchedule(seed, size, sector, ios, max_sectors, trims)
    if map_text is not None:
        gens = parse_gen_map(map_text)
        expect(np.array_equal(gens, sch.replay(epochs)), f"{c.name}: blktest's final map differs from the host's replay")
    problems = sch.check_after_crash(out, epochs)
    os.unlink(out)
    expect(not problems, f"{c.name}: decrypted payload differs from the model: {problems[:10]}")


def host_verify_ntfs(c, expected, ignore=("tree_extra",)):
    out = os.path.join(WORK, c.name + "_dec.img")
    c.decrypt_to(out)
    ok, txt = ntfs_check(out)
    expect(ok, f"{c.name}: ntfsfix -n reports problems:\n{txt[-2000:]}")
    got = ntfs_extract(out, os.path.join(WORK, c.name + "_x"))
    shutil.rmtree(os.path.join(WORK, c.name + "_x"), ignore_errors=True)
    os.unlink(out)
    probs = compare_trees(expected, got, ignore=ignore)
    expect(not probs, f"{c.name}: files read on the host differ: {probs[:10]}")


def host_verify_exfat(c, expected, ignore=()):
    out = os.path.join(WORK, c.name + "_dec.img")
    c.decrypt_to(out)
    ok, txt = exfat_check(out)
    expect(ok, f"{c.name}: fsck.exfat -n reports problems:\n{txt[-2000:]}")
    fs = ExFat(out)
    try:
        got = fs.tree_hashes()
    finally:
        fs.close()
    os.unlink(out)
    got = {k: v for k, v in got.items() if not k.startswith("System Volume Information")}
    probs = compare_trees(expected, got, ignore=ignore)
    expect(not probs, f"{c.name}: files read on the host differ: {probs[:10]}")


# ---------------------------------------------------------------------------
# T1 discovery
# ---------------------------------------------------------------------------

@test("T1", "discovery: list and dump on GPT, MBR and whole disks; open and close by every name form")
def t1(ctx):
    vm = ctx.vm
    files = {"hello.txt": b"discovery\r\n", "blob.bin": gen_bytes(ctx.seed, 1, 300000)}
    hashes = {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}

    c1 = ctx.ntfs_container("t1_l2argon", luks2(kdf=["--pbkdf", "argon2id", "--pbkdf-memory", "65536", "--pbkdf-force-iterations", "4",
                                                     "--pbkdf-parallel", "2"], extra=["--label", "WLDISC2"]), 64 * MiB, files)
    c2 = ctx.ntfs_container("t1_l1essiv", luks1("aes-cbc-essiv:sha256", 256, "sha1"), 32 * MiB, files)
    c3 = ctx.ntfs_container("t1_l2two", luks2(key=256, sector=512), 32 * MiB, files)
    with open(os.path.join(WORK, "t1_second.txt"), "wb") as f:
        f.write(b"second slot")
    run(CS + ["luksAddKey", "--key-file", "-", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", c3.path,
              os.path.join(WORK, "t1_second.txt")], PW.encode())
    c4 = ctx.ntfs_container("t1_l1whole", luks1("aes-xts-plain64", 512, "sha512"), 32 * MiB, files)
    plain = os.path.join(WORK, "t1_plainntfs.img")
    mkntfs(plain, 32 * MiB, "PLAINNTFS")

    disk_a = os.path.join(WORK, "t1_gpt.img")
    offs_a = make_gpt_disk(disk_a, [(c1.path, c1.total_size, "8300"), (plain, 32 * MiB, "0700"), (c2.path, c2.total_size, "0700")],
                           c1.total_size + c2.total_size + 32 * MiB + 4 * MiB)
    disk_b = os.path.join(WORK, "t1_mbr.img")
    offs_b = make_mbr_disk(disk_b, [(c3.path, c3.total_size, 0x83)], c3.total_size + 2 * MiB)
    ctx.protect("c1 (GPT p1)", disk_a, offs_a[0])
    ctx.protect("c2 (GPT p3)", disk_a, offs_a[2])
    ctx.protect("c3 (MBR p1)", disk_b, offs_b[0])
    ctx.protect("c4 (whole disk)", c4.path, 0)

    na = ctx.attach("t1a", disk_a)
    nb = ctx.attach("t1b", disk_b)
    nc = ctx.attach("t1c", c4.path)

    rc, out = vm.winluks("list")
    expect(rc == 0, f"list failed: {out}")
    rows = {}
    for line in out.splitlines():
        m = re.match(r"^(disk\d+(?:p\d+)?)\s+[\d.]+ \S+\s+(\S+)(?:\s+(\S+))?(?:\s+(.*))?$", line.strip())
        if m:
            rows[m.group(1)] = (m.group(2), m.group(3) or "", m.group(4) or "")
    log(f"list: {rows}")
    for dev, ver, c in ((f"disk{na}p1", "LUKS2", c1), (f"disk{na}p3", "LUKS1", c2), (f"disk{nb}p1", "LUKS2", c3), (f"disk{nc}", "LUKS1", c4)):
        expect(dev in rows, f"list doesn't show {dev}:\n{out}")
        expect(rows[dev][0] == ver and rows[dev][1] == c.uuid, f"list: {dev} is {rows[dev]}, expected {ver} {c.uuid}")
    expect(rows.get(f"disk{na}p2", ("?",))[0] == "-", f"list: the plain NTFS partition isn't shown as non-LUKS: {rows.get(f'disk{na}p2')}")
    expect('label "WLDISC2"' in rows[f"disk{na}p1"][2], f"list doesn't show the LUKS2 label: {rows[f'disk{na}p1']}")

    # dump against cryptsetup's own view
    for dev, c, img, off in ((f"disk{na}p1", c1, disk_a, offs_a[0]), (f"disk{na}p3", c2, disk_a, offs_a[2]), (f"disk{nb}p1", c3, disk_b, offs_b[0])):
        rc, out = vm.winluks(f"dump {dev}")
        expect(rc == 0, f"dump {dev} failed: {out}")
        cs = run(["cryptsetup", "luksDump", c.path]).stdout.decode()
        expect(f"UUID:           {c.uuid}" in out, f"dump {dev}: wrong UUID:\n{out}")
        cipher = re.search(r"(?:Cipher name|cipher):\s+(\S+)", cs)
        mode = re.search(r"Cipher mode:\s+(\S+)", cs)
        want = f"{cipher.group(1)}-{mode.group(1)}" if mode else cipher.group(1)
        expect(f"cipher:         {want}" in out, f"dump {dev}: cipher isn't {want}:\n{out}")
        nslots = len(re.findall(r"^\s+\d+: luks2", cs, re.M)) if not c.luks1 else len(re.findall(r"Key Slot \d+: ENABLED", cs))
        expect(len(re.findall(r"^\s+\d+: usable", out, re.M)) == nslots, f"dump {dev}: {nslots} key slots expected:\n{out}\n{cs}")
    rc, out = vm.winluks(f"dump disk{na}p1")
    expect("argon2id" in out and "label:          WLDISC2" in out and "sector size:    4096" in out, f"dump details:\n{out}")

    # open by every name form, check the files, close by every name form
    letters = [ctx.letter() for _ in range(4)]
    for dev, pw, letter in ((f"UUID={c1.uuid}", PW, letters[0]), (f"disk{na}p3", PW, letters[1]), (f"disk{nb}p1", "second slot", letters[2]),
                            (f"\\\\.\\PhysicalDrive{nc}", PW, letters[3])):
        vol, l, out = ctx.open(dev, pw, f"--letter {letter}")
        expect(l == letter, f"open {dev}: drive letter {l}, asked for {letter}: {out}")
        expect("NTFS" in out, f"open {dev}: NTFS not recognized: {out}")
        for name, h in hashes.items():
            expect(ctx.sha(f"{letter}:\\{name}") == h, f"{dev}: {name} reads back wrong")
    st = ctx.status()
    expect(st.count("active") == 4, f"status doesn't show 4 open volumes:\n{st}")

    ctx.open(f"disk{na}p2", PW, "", expect_rc=3)                       # not LUKS
    ctx.open(f"disk{na}p1", PW, "--no-letter", expect_rc=4)            # already open (exclusively)

    ctx.close(f"{letters[0]}:")
    ctx.close(f"UUID={c2.uuid}")
    vols = re.findall(r"volume (\d+): active", ctx.status())
    ctx.close(f"disk{nb}p1")
    ctx.close(vols[-1])
    expect("no containers are open" in ctx.status(), "volumes left open")
    for l in letters:
        code, out, _ = vm.ps(f"Test-Path {l}:\\")
        expect("False" in out, f"drive {l}: still exists after close")


# ---------------------------------------------------------------------------
# T2 refusal paths, key slots, key files, detached and damaged headers
# ---------------------------------------------------------------------------

@test("T2", "passphrases, key slots (Argon2id up to 4 GiB, Argon2i, PBKDF2), key files, unicode, unsupported and damaged headers, the secondary header, detached header")
def t2(ctx):
    vm = ctx.vm
    files = {"check.txt": b"refusal paths\r\n"}
    h_check = hashlib.sha256(files["check.txt"]).hexdigest()
    payload = 16 * MiB
    base = ctx.ntfs_container("t2_base", luks2(), payload, files)
    kf = os.path.join(WORK, "t2_keyfile.bin")
    with open(kf, "wb") as f:
        f.write(gen_bytes(ctx.seed, 77, 4096))
    slot2 = os.path.join(WORK, "t2_slot2.txt")
    uni = "pässwörd ünïcødé 日本語 🔑"
    with open(slot2, "wb") as f:
        f.write(uni.encode("utf-8"))
    run(CS + ["luksAddKey", "--key-file", "-", "--new-keyfile-offset", "100", "--new-keyfile-size", "64"] + FAST_KDF + [base.path, kf],
        PW.encode())
    run(CS + ["luksAddKey", "--key-file", "-"] + FAST_KDF + [base.path, slot2], PW.encode())
    # key slots with the KDFs and costs people use: slot 3 cryptsetup's default Argon2id
    # (1 GiB, 4 threads), slot 4 Argon2i, slot 5 PBKDF2-SHA512 with a million iterations, slot 6
    # Argon2id at the format's maximum memory (4 GiB)
    kdf_slots = {
        3: ("argon2id 1 GiB x4", ["--pbkdf", "argon2id", "--pbkdf-memory", "1048576", "--pbkdf-parallel", "4", "--pbkdf-force-iterations", "4"]),
        4: ("argon2i 256 MiB x1", ["--pbkdf", "argon2i", "--pbkdf-memory", "262144", "--pbkdf-parallel", "1", "--pbkdf-force-iterations", "6"]),
        5: ("pbkdf2-sha512 1M", ["--pbkdf", "pbkdf2", "--hash", "sha512", "--pbkdf-force-iterations", "1000000"]),
        6: ("argon2id 4 GiB x4", ["--pbkdf", "argon2id", "--pbkdf-memory", "4194304", "--pbkdf-parallel", "4", "--pbkdf-force-iterations", "4"]),
    }
    for n, (_, args) in kdf_slots.items():
        nf = os.path.join(WORK, f"t2_kdf{n}.txt")
        with open(nf, "w") as f:
            f.write(f"kdf slot {n} passphrase")
        run(CS + ["luksAddKey", "--key-file", "-", "--new-key-slot", str(n)] + args + [base.path, nf], PW.encode())
    hdr_backup = os.path.join(WORK, "t2_header.img")
    if os.path.exists(hdr_backup):
        os.unlink(hdr_backup)
    run(CS + ["luksHeaderBackup", base.path, "--header-backup-file", hdr_backup])

    variants = {}

    def variant(name, fn):
        p = os.path.join(WORK, f"t2_{name}.luks")
        shutil.copyfile(base.path, p)
        fn(p)
        variants[name] = p

    variant("good", lambda p: None)
    variant("reencrypt", lambda p: run(CS + ["reencrypt", "--init-only", "--key-slot", "0"] + FAST_KDF + ["--key-file", "-", p], PW.encode()))
    variant("serpent", lambda p: rewrite_json(p, lambda js: js["segments"]["0"].__setitem__("encryption", "serpent-xts-plain64")))
    variant("integrity", lambda p: rewrite_json(p, lambda js: js["segments"]["0"].__setitem__(
        "integrity", {"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none"})))
    variant("future", lambda p: rewrite_json(p, lambda js: js["config"].__setitem__("requirements", {"mandatory": ["future-feature"]})))
    variant("badprimary", lambda p: corrupt(p, 0, 8))
    hdr_size = struct.unpack(">Q", open(base.path, "rb").read(16)[8:16])[0]
    variant("badboth", lambda p: (corrupt(p, 0, 8), corrupt(p, hdr_size, 8)))
    variant("wiped", lambda p: copy_region("/dev/zero", 0, p, 0, DATA_OFFSET))

    names = list(variants)
    disk = os.path.join(WORK, "t2_gpt.img")
    offs = make_gpt_disk(disk, [(variants[n], base.total_size, "8300") for n in names], base.total_size * len(names) + 4 * MiB)
    for i, n in enumerate(names):
        ctx.protect(f"t2 {n}", disk, offs[i])
    nd = ctx.attach("t2", disk)
    vm.push([kf, hdr_backup])
    part = {n: f"disk{nd}p{i + 1}" for i, n in enumerate(names)}
    good = part["good"]

    def tp(dev, pw, args, want, why):
        rc, out = vm.winluks(f"open {dev} --test-passphrase {args}", passphrase=pw)
        expect(rc == want, f"{why}: exit code {rc}, expected {want}:\n{out}")
        return out

    tp(good, "wrong passphrase", "", 2, "wrong passphrase")
    tp(good, PW, "", 0, "right passphrase")
    tp(good, uni, "", 0, "unicode passphrase (UTF-8, as cryptsetup hashes it)")
    tp(good, uni, "--key-slot 0", 2, "unicode passphrase limited to slot 0")
    tp(good, PW, "--key-slot 2", 2, "slot 0's passphrase limited to slot 2")
    out = tp(good, uni, "--key-slot 2", 0, "unicode passphrase limited to its own slot")
    expect("key slot 2" in out, f"wrong slot reported: {out}")
    kfg = f"{GUEST_DIR}\\t2_keyfile.bin"
    out = tp(good, None, f"--key-file {kfg} --keyfile-offset 100 --keyfile-size 64", 0, "key file with offset and size")
    expect("key slot 1" in out, f"key file opened the wrong slot: {out}")
    tp(good, None, f"--key-file {kfg} --keyfile-offset 99 --keyfile-size 64", 2, "key file at the wrong offset")
    tp(good, None, f"--key-file {kfg} --keyfile-offset 100 --keyfile-size 63", 2, "key file one byte short")
    tp(good, None, f"--key-file {kfg}", 2, "whole key file")
    for n, (what, _) in kdf_slots.items():
        t0 = time.time()
        out = tp(good, f"kdf slot {n} passphrase", "", 0, f"{what} slot (all slots searched)")
        expect(f"key slot {n}" in out, f"{what}: wrong slot reported: {out}")
        log(f"{what}: unlocked slot {n} in {time.time() - t0:.1f} s")
    tp(good, "kdf slot 6 passphrase", "--key-slot 3", 2, "slot 6's passphrase limited to slot 3")

    for n, why in (("reencrypt", "reencryption in progress"), ("serpent", "serpent cipher"), ("integrity", "dm-integrity"),
                   ("future", "unknown mandatory requirement"), ("badboth", "both headers damaged"), ("wiped", "no header")):
        rc, out = vm.winluks(f"open {part[n]} --no-letter", passphrase=PW)
        expect(rc == 3, f"{why}: exit code {rc}, expected 3 (unsupported):\n{out}")
        log(f"{why}: refused: {out.strip().splitlines()[-1] if out.strip() else ''}")

    # the secondary header alone (the driver must look for it at the secondary offset)
    letter = ctx.letter()
    vol, l, out = ctx.open(part["badprimary"], PW, f"--letter {letter}")
    expect(ctx.sha(f"{letter}:\\check.txt") == h_check, "opened through the secondary header, but the data is wrong")
    ctx.close(f"{letter}:")

    # detached header: the device's own header area is zeroes
    vol, l, out = ctx.open(part["wiped"], PW, f"--header {GUEST_DIR}\\t2_header.img --letter {letter}")
    expect(ctx.sha(f"{letter}:\\check.txt") == h_check, "opened with a detached header, but the data is wrong")
    expect("detached-header" in ctx.status(), "status doesn't show the detached header")
    ctx.close(f"{letter}:")

    # a detached header pointed at the wrong device (disk numbers shift when disks come and
    # go): one with a file system or a partition table is refused, by the CLI and by the
    # driver (CLI check skipped), and nothing on it changes
    plain = plain_ntfs_disk(ctx, "t2plain", 64 * MiB, ctx.letter())
    code, out, _ = vm.ps("(Get-Disk | Where-Object SerialNumber -like '*T2PLAIN*').Number", timeout=120)
    np_ = int(out.strip().splitlines()[-1])
    before = hashlib.sha256(open(plain, "rb").read()).hexdigest()
    for dev, what in ((f"disk{np_}p1", "an NTFS partition"), (f"disk{np_}", "a partitioned whole disk")):
        rc, out = vm.winluks(f"open {dev} --header {GUEST_DIR}\\t2_header.img --no-letter", passphrase=PW)
        expect(rc == 3 and "not the data of this container" in out, f"detached header on {what}: exit code {rc}:\n{out}")
        if dev.endswith("p1"):
            log(f"detached header on {what}: refused by the CLI")
            continue   # mounted: the driver's exclusive open would fail as busy before its own check
        rc, out = vm.winluks(f"open {dev} --header {GUEST_DIR}\\t2_header.img --no-letter", passphrase=PW,
                             env={"WINLUKS_TEST_SKIP_DEVICE_CHECK": "1"})
        expect(rc != 0 and "partition table, a file system or another container" in out,
               f"the driver opened {what} with a detached header: exit code {rc}:\n{out}")
        log(f"detached header on {what}: refused by the CLI and by the driver")
    expect("no containers are open" in ctx.status(), "a refused open left a volume behind")
    vm.detach("t2plain")
    expect(hashlib.sha256(open(plain, "rb").read()).hexdigest() == before, "a refused open changed the disk")
    os.unlink(plain)

    # PARTUUID=: the GPT partition's own GUID, stable when disk numbers change
    code, out, _ = vm.ps(f"(Get-Partition -DiskNumber {nd} -PartitionNumber {names.index('good') + 1}).Guid", timeout=120, check=True)
    guid = out.strip().splitlines()[-1].strip("{}")
    vol, l, out = ctx.open(f"PARTUUID={guid}", PW, f"--letter {letter}")
    expect(ctx.sha(f"{letter}:\\check.txt") == h_check, "opened by PARTUUID=, but the data is wrong")
    ctx.close(f"{letter}:")
    rc, out = vm.winluks("open PARTUUID=01234567-89ab-cdef-0123-456789abcdef --no-letter", passphrase=PW)
    expect(rc != 0, f"open by an unknown PARTUUID: exit code {rc}")

    rc, out = vm.winluks("open")
    expect(rc == 1, f"open without a device: exit code {rc}, expected 1")
    rc, out = vm.winluks("open diskX9 --bogus")
    expect(rc == 1, f"unknown option: exit code {rc}, expected 1")
    rc, out = vm.winluks("open disk999", passphrase=PW)
    expect(rc != 0, "a nonexistent disk opened")


# ---------------------------------------------------------------------------
# T3 raw block oracle
# ---------------------------------------------------------------------------

T3_CONFIGS = [
    # name, luksFormat args, disk logical sector, layout, max sectors per I/O, threads
    ("l2-xts512-4k", luks2("aes-xts-plain64", 512, 4096), 512, "whole", 512, 8),
    ("l2-xts256-512", luks2("aes-xts-plain64", 256, 512), 512, "whole", 4096, 16),
    # AES-192: CBC (OpenSSL, which cryptsetup uses without AF_ALG, has no XTS-AES-192; the host vectors cover it)
    ("l2-essiv192-4k-4kn", luks2("aes-cbc-essiv:sha256", 192, 4096), 4096, "whole", 256, 8),
    ("l2-xts512-512-on-4kn", luks2("aes-xts-plain64", 512, 512), 4096, "whole", 256, 8),
    ("l2-essiv-4k-gpt", luks2("aes-cbc-essiv:sha256", 256, 4096), 512, "gpt", 128, 8),
    ("l2-xtsplain-4k", luks2("aes-xts-plain", 512, 4096), 512, "whole", 128, 8),
    ("l2-cbcplain64-2k", luks2("aes-cbc-plain64", 128, 2048), 512, "whole", 128, 8),
    ("l1-xts512-mbr", luks1("aes-xts-plain64", 512, "sha512"), 512, "mbr", 1024, 8),
    ("l1-essiv", luks1("aes-cbc-essiv:sha256", 256, "sha256"), 512, "whole", 128, 8),
    ("l1-cbcplain", luks1("aes-cbc-plain", 256, "sha1"), 512, "whole", 64, 4),
    ("l1-xtsplain-256", luks1("aes-xts-plain", 256, "sha256"), 512, "whole", 64, 4),
]


@test("T3", "raw block oracle: blktest on every cipher, sector size and layout; decrypted by cryptsetup and compared")
def t3(ctx):
    vm = ctx.vm
    payload = 64 * MiB
    epochs, ios = 10, 200
    for i, (name, fmt, lsec, layout, max_sectors, threads) in enumerate(T3_CONFIGS):
        log(f"T3 {name}")
        seed = ctx.seed * 100 + i
        c = ctx.pattern_container("t3_" + name.replace("-", "_"), fmt, payload, seed)
        if layout == "gpt":
            img = os.path.join(WORK, "t3_disk.img")
            base = make_gpt_disk(img, [(c.path, c.total_size, "8300")], c.total_size + 4 * MiB)[0]
        elif layout == "mbr":
            img = os.path.join(WORK, "t3_disk.img")
            base = make_mbr_disk(img, [(c.path, c.total_size, 0x83)], c.total_size + 2 * MiB)[0]
        else:
            img, base = c.path, 0
        hh = region_sha256(img, base, DATA_OFFSET)
        ident = f"t3{i}"
        n = ctx.attach(ident, img, sector=lsec)
        dev = f"disk{n}p1" if layout != "whole" else f"disk{n}"
        vol, _, out = ctx.open(dev, PW, "--no-letter")
        sector = max(c.sector, lsec)
        st = ctx.status()
        expect(f"{sector}-byte sectors" in st, f"{name}: volume should have {sector}-byte sectors:\n{st}")
        out = ctx.blk(vol, seed, epochs, ios, threads, max_sectors, map_out=f"{GUEST_DIR}\\t3_map.txt")
        expect("BLKTEST_OK" in out and "VERIFY start: ok" in out and "VERIFY end: ok" in out, f"{name}: blktest failed:\n{out[-3000:]}")
        dev_path = f"\\\\?\\GLOBALROOT\\Device\\WinLuksVolume{vol}"
        code, eout, _ = vm.ps(f"& {GUEST_DIR}\\blktest.exe edge '{dev_path}'")
        expect("BLKTEST_OK" in eout, f"{name}: bounds/alignment checks failed:\n{eout}")
        odd = sorted({m.group(1) for m in re.finditer(r"off alignment: (exact|refused)", eout)})
        big = len(re.findall(r"MiB transfer at \d+ \(not aligned to it\): exact", eout))
        log(f"{name}: edges fine; odd-address buffers {'/'.join(odd)}, {big} big transfer(s) exact")
        map_text = ctx.guest_text(f"{GUEST_DIR}\\t3_map.txt")
        ctx.close(str(vol))
        vm.detach(ident)
        expect(region_sha256(img, base, DATA_OFFSET) == hh, f"{name}: the LUKS header changed")
        if base:
            copy_region(img, base, c.path, 0, c.total_size)
        # edge wrote and restored the last sector: content is unchanged
        host_verify_blk(c, seed, payload, sector, ios, max_sectors, 0, epochs, map_text)
        ctx.done_with(c.path)
        if img != c.path:
            os.unlink(img)


# ---------------------------------------------------------------------------
# T4/T5 interop with Linux tools (NTFS and exFAT, Linux- and Windows-made)
# ---------------------------------------------------------------------------

@test("T5", "interop: Linux-made NTFS/exFAT read in Windows; Windows writes NTFS and exFAT; chkdsk; checked by ntfs-3g, 7-Zip, fsck.exfat")
def t5(ctx):
    vm = ctx.vm
    tree = make_tree(os.path.join(WORK, "tree"), ctx.seed)
    vm.push_tree(os.path.join(WORK, "tree"), TREE_GUEST)
    expected_tree = {"tree/" + k: v for k, v in tree.items()}

    # A: NTFS made by mkntfs, files put in by ntfscp (T4: Linux -> Windows)
    lin_files = {f"lin_{i:02d}_{s}.bin": gen_bytes(ctx.seed, 9000 + i, s) for i, s in enumerate([0, 1, 4095, 4096, 65537, 1048576, 5 * MiB + 3])}
    lin_files["\u00fcnic\u00f6de_\u65e5\u672c.txt"] = "Linux \u2192 Windows\r\n".encode()
    lin_hashes = {k: hashlib.sha256(v).hexdigest() for k, v in lin_files.items()}
    cases = [
        ("a", "ntfs-linux", luks2(), 512, 192 * MiB, "linux-ntfs"),
        ("b", "exfat-win", luks1("aes-cbc-essiv:sha256", 256), 512, 160 * MiB, "win-exfat"),
        ("c", "ntfs-win-4kn", luks2("aes-xts-plain64", 512, 4096), 4096, 160 * MiB, "win-ntfs"),
        ("d", "exfat-linux", luks2("aes-xts-plain64", 256, 4096), 512, 160 * MiB, "linux-exfat"),
    ]
    for ident, name, fmt, lsec, payload, kind in cases:
        log(f"T5 {name}")
        cname = "t5_" + name.replace("-", "_")
        if kind == "linux-ntfs":
            c = ctx.ntfs_container(cname, fmt, payload, lin_files)
        elif kind == "linux-exfat":
            plain = os.path.join(WORK, cname + "_plain.img")
            mkexfat(plain, payload, "WLEXFAT", sector=4096)
            c = ctx.container(cname, fmt, payload, plain)
            os.unlink(plain)
        else:
            c = ctx.container(cname, fmt, payload)
        ctx.protect(name, c.path)
        n = ctx.attach("t5" + ident, c.path, sector=lsec)
        letter = ctx.letter()
        vol, l, out = ctx.open(f"disk{n}", PW, f"--letter {letter}")
        if kind == "win-exfat" or kind == "win-ntfs":
            fs = "exFAT" if "exfat" in kind else "NTFS"
            code, fout, ferr = vm.ps(f"format {letter}: /FS:{fs} /Q /Y /V:WL{ident.upper()} 2>&1 | Out-String; \"RC=$LASTEXITCODE\"", timeout=900)
            expect("RC=0" in fout, f"{name}: format failed:\n{fout}\n{ferr}")
        else:
            expect(("NTFS" if "ntfs" in kind else "exFAT") in out, f"{name}: file system not recognized: {out}")
        if kind == "linux-ntfs":
            for k, h in lin_hashes.items():
                expect(ctx.sha(f"{letter}:\\{k}") == h, f"{name}: {k} (written by ntfs-3g) reads back wrong in Windows")
        ctx.copy_tree(letter)
        got = vm.guest_tree_hashes(f"{letter}:\\tree")
        probs = compare_trees(tree, got)
        expect(not probs, f"{name}: tree differs in the guest: {probs[:10]}")
        ctx.expect_chkdsk(letter)
        ctx.close(f"{letter}:")
        vm.detach("t5" + ident)
        exp = dict(expected_tree)
        if kind == "linux-ntfs":
            exp.update(lin_hashes)
        if "ntfs" in kind:
            host_verify_ntfs(c, exp)
        else:
            host_verify_exfat(c, exp)
        ctx.done_with(c.path)


# ---------------------------------------------------------------------------
# T6 fsx
# ---------------------------------------------------------------------------

@test("T6", "fsx on NTFS and exFAT: buffered, unbuffered, write-through, mapped I/O, truncation, sparse ranges; compared after a remount")
def t6(ctx):
    vm = ctx.vm
    for ident, fmt, fs, ops in (("n", luks2(), "NTFS", 30000), ("x", luks1("aes-xts-plain64", 256), "exFAT", 20000)):
        cname = f"t6_{fs.lower()}"
        c = ctx.container(cname, fmt, 256 * MiB)
        ctx.protect(cname, c.path)
        n = ctx.attach("t6" + ident, c.path)
        letter = ctx.letter()
        ctx.open(f"disk{n}", PW, f"--letter {letter}")
        code, fout, _ = vm.ps(f"format {letter}: /FS:{fs} /Q /Y 2>&1 | Out-String; \"RC=$LASTEXITCODE\"", timeout=900)
        expect("RC=0" in fout, f"format {fs} failed:\n{fout}")
        model = f"{GUEST_DIR}\\t6_model_{ident}.bin"
        code, out, _ = vm.ps(f"& {GUEST_DIR}\\fsx.exe fsx {letter}:\\fsx.bin {ctx.seed + ord(ident)} {ops} 16777216 {model}; \"RC=$LASTEXITCODE\"",
                             timeout=3600)
        expect("RC=0" in out, f"fsx on {fs} failed:\n{out[-3000:]}")
        ctx.close(f"{letter}:")
        ctx.open(f"disk{n}", PW, f"--letter {letter}")
        expect(ctx.sha(f"{letter}:\\fsx.bin") == ctx.sha(model), f"{fs}: the file differs from fsx's model after a remount")
        ctx.expect_chkdsk(letter)
        ctx.close(f"{letter}:")
        vm.detach("t6" + ident)
        model_hash = ctx.sha(model)
        out = os.path.join(WORK, cname + "_dec.img")
        c.decrypt_to(out)
        if fs == "NTFS":
            got = ntfs_extract(out, os.path.join(WORK, cname + "_x"))
            shutil.rmtree(os.path.join(WORK, cname + "_x"), ignore_errors=True)
        else:
            e = ExFat(out)
            got = e.tree_hashes()
            e.close()
        os.unlink(out)
        expect(got.get("fsx.bin") == model_hash, f"{fs}: fsx.bin decrypted on the host differs from the model")
        ctx.done_with(c.path)


# ---------------------------------------------------------------------------
# T7 parallel stress
# ---------------------------------------------------------------------------

@test("T7", "parallel stress: 3 raw volumes and 1 NTFS volume at once, with a memory hog")
def t7(ctx):
    vm = ctx.vm
    payload = 96 * MiB
    cfgs = [("a", luks2(), 512), ("b", luks1("aes-cbc-essiv:sha256", 256), 512), ("c", luks2("aes-xts-plain", 256, 4096), 4096)]
    blks = []
    for i, (ident, fmt, lsec) in enumerate(cfgs):
        seed = ctx.seed * 1000 + i
        c = ctx.pattern_container(f"t7_{ident}", fmt, payload, seed)
        ctx.protect(f"t7 {ident}", c.path)
        n = ctx.attach("t7" + ident, c.path, sector=lsec)
        vol, _, _ = ctx.open(f"disk{n}", PW, "--no-letter")
        blks.append((ident, c, seed, vol, max(c.sector, lsec)))
    cn = ctx.container("t7_ntfs", luks2(), 256 * MiB)
    ctx.protect("t7 ntfs", cn.path)
    n = ctx.attach("t7n", cn.path)
    letter = ctx.letter()
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    vm.ps(f"format {letter}: /FS:NTFS /Q /Y", timeout=900)

    pids = []
    for ident, c, seed, vol, sector in blks:
        dev = f"\\\\?\\GLOBALROOT\\Device\\WinLuksVolume{vol}"
        pids.append(ctx.spawn_tool(f"{GUEST_DIR}\\blktest.exe run {dev} {seed} 15 250 8 256 0 - {GUEST_DIR}\\t7_map_{ident}.txt --verify-end",
                                   f"{GUEST_DIR}\\t7_out_{ident}.txt"))
    pids.append(ctx.spawn_tool(f"{GUEST_DIR}\\fsx.exe fsx {letter}:\\fsx.bin {ctx.seed} 15000 33554432 {GUEST_DIR}\\t7_model.bin",
                               f"{GUEST_DIR}\\t7_out_fsx.txt"))
    hog = ctx.spawn_tool(f"{GUEST_DIR}\\fsx.exe hog 3000 900", f"{GUEST_DIR}\\t7_out_hog.txt")
    ctx.wait_pids(pids, 3600)
    vm.kill(hog)
    for ident, c, seed, vol, sector in blks:
        out = ctx.guest_text(f"{GUEST_DIR}\\t7_out_{ident}.txt")
        expect("BLKTEST_OK" in out and "VERIFY end: ok" in out, f"t7 {ident}: blktest failed:\n{out[-2000:]}")
    out = ctx.guest_text(f"{GUEST_DIR}\\t7_out_fsx.txt")
    expect("bad" not in out.lower() and ctx.sha(f"{letter}:\\fsx.bin") == ctx.sha(f"{GUEST_DIR}\\t7_model.bin"),
           f"t7: fsx failed:\n{out[-2000:]}")
    ctx.expect_chkdsk(letter)
    maps = {ident: ctx.guest_text(f"{GUEST_DIR}\\t7_map_{ident}.txt") for ident, *_ in blks}
    vm.winluks("close --all", timeout=300)
    expect("no containers are open" in ctx.status(), "t7: volumes left open")
    vm.detach_all()
    for ident, c, seed, vol, sector in blks:
        host_verify_blk(c, seed, payload, sector, 250, 256, 0, 15, maps[ident])


# ---------------------------------------------------------------------------
# T8 lifecycle
# ---------------------------------------------------------------------------

@test("T8", "close semantics: busy refusal, forced close under handles and writes, reopen, repeated cycles")
def t8(ctx):
    vm = ctx.vm
    files = {"keep.bin": gen_bytes(ctx.seed, 5, 2 * MiB + 17)}
    hkeep = hashlib.sha256(files["keep.bin"]).hexdigest()
    c = ctx.ntfs_container("t8", luks2(), 256 * MiB, files)
    ctx.protect("t8", c.path)
    n = ctx.attach("t8", c.path)
    letter = ctx.letter()
    dev = f"disk{n}"

    ctx.open(dev, PW, f"--letter {letter}")
    holder = vm.hold_open(f"{letter}:\\held.txt")
    out = ctx.close(f"{letter}:", expect_rc=4)
    expect("in use" in out, f"busy close message: {out}")
    expect("active" in ctx.status(), "volume closed although busy")
    expect(ctx.sha(f"{letter}:\\keep.bin") == hkeep, "file unreadable after a refused close")

    # a writer that keeps writing through an open handle
    writer = vm.spawn("powershell -NoProfile -Command \"$b = New-Object byte[] 65536; "
                      f"$f = [IO.File]::Open('{letter}:\\writer.bin','OpenOrCreate','ReadWrite','ReadWrite'); "
                      "while ($true) { try { $f.Write($b, 0, $b.Length); $f.Flush($true); "
                      f"Add-Content {GUEST_DIR}\\t8_writer.log ok }} catch {{ Add-Content {GUEST_DIR}\\t8_writer.log ('ERR ' + $_.Exception.Message); break }}; "
                      "Start-Sleep -Milliseconds 50 }\"")
    time.sleep(5)
    ctx.close(f"{letter}:", force=True)
    time.sleep(5)
    wlog = ctx.guest_text(f"{GUEST_DIR}\\t8_writer.log")
    expect("ok" in wlog and "ERR" in wlog, f"the writer should have succeeded, then failed after the forced close:\n{wlog[-500:]}")
    expect(vm.alive(holder), "the process holding a file died (it should just have a dead handle)")
    vm.kill(holder)
    vm.kill(writer)

    ctx.open(dev, PW, f"--letter {letter}")
    ctx.expect_chkdsk(letter)
    expect(ctx.sha(f"{letter}:\\keep.bin") == hkeep, "file damaged by the forced close")
    ctx.close(f"{letter}:")

    # repeated open/write/close cycles
    for i in range(12):
        ctx.open(dev, PW, f"--letter {letter}")
        code, out, err = vm.ps(f"Set-Content -LiteralPath {letter}:\\cycle_{i}.txt -Value 'cycle {i}' -NoNewline", timeout=120)
        expect(code == 0, f"cycle {i}: write failed: {err}")
        ctx.close(f"{letter}:")
    ctx.open(dev, PW, f"--letter {letter}")
    for i in range(12):
        expect(ctx.guest_text(f"{letter}:\\cycle_{i}.txt").strip() == f"cycle {i}", f"cycle {i}: content lost")
    ctx.close(f"{letter}:")

    # forced close racing a burst of file creation
    for r in range(4):
        ctx.open(dev, PW, f"--letter {letter}")
        burst = ctx.spawn_tool(f"{GUEST_DIR}\\fsx.exe fill {letter}:\\fill{r} {ctx.seed + r}", f"{GUEST_DIR}\\t8_fill.txt")
        time.sleep(3 + r)
        ctx.close(f"{letter}:", force=True)
        time.sleep(3)
        vm.kill(burst)
        ctx.open(dev, PW, f"--letter {letter}")
        ok, out = ctx.chkdsk(letter)
        expect(ok, f"forced close during writes (round {r}) left NTFS inconsistent:\n{out[-2000:]}")
        expect(ctx.sha(f"{letter}:\\keep.bin") == hkeep, "untouched file damaged by a forced close during writes")
        ctx.close(f"{letter}:", force=True)


# ---------------------------------------------------------------------------
# T9 flush propagation
# ---------------------------------------------------------------------------

@test("T9", "flush propagation: FlushFileBuffers on the volume and on files reaches the disk; nothing is left unflushed after close")
def t9(ctx):
    vm = ctx.vm
    c = ctx.container("t9", luks2(), 128 * MiB)
    ctx.protect("t9", c.path)
    cd = ctx.cache_disk("t9", c.path)
    n = ctx.attach("t9", c.path, nbd=cd)
    letter = ctx.letter()
    vol, _, _ = ctx.open(f"disk{n}", PW, f"--letter {letter}")
    vm.ps(f"format {letter}: /FS:NTFS /Q /Y", timeout=900)
    time.sleep(3)

    s0 = cd.stats()
    code, out, err = vm.ps(f"$f = [IO.File]::Open('{letter}:\\flushme.bin','Create','ReadWrite','None'); $b = New-Object byte[] 1048576; "
                           "$f.Write($b, 0, $b.Length); $f.Flush($true); $f.Close()")
    s1 = cd.stats()
    expect(s1["flushes"] > s0["flushes"], f"FlushFileBuffers on a file didn't reach the disk: {s0} -> {s1}")
    log(f"file flush: flushes {s0['flushes']} -> {s1['flushes']}, pending atoms {s1['pending_atoms']}")

    # write-through (FILE_FLAG_WRITE_THROUGH) must reach the disk as FUA writes or flushes, without FlushFileBuffers
    code, out, err = vm.ps("$ErrorActionPreference = 'Stop'; "
                           f"$f = New-Object IO.FileStream('{letter}:\\wt.bin', [IO.FileMode]::Create, [IO.FileAccess]::ReadWrite, "
                           "[IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough); $b = New-Object byte[] 262144; "
                           "$f.Write($b, 0, $b.Length); $f.Close(); 'WT_OK'")
    expect("WT_OK" in out, f"write-through write failed: {out} {err}")
    s1b = cd.stats()
    log(f"write-through: FUA writes {s1['fua_writes']} -> {s1b['fua_writes']}, flushes {s1['flushes']} -> {s1b['flushes']}, "
        f"pending atoms {s1b['pending_atoms']}")
    expect(s1b["fua_writes"] > s1["fua_writes"] or s1b["flushes"] > s1["flushes"],
           f"a write-through write reached the disk neither as FUA nor with a flush: {s1} -> {s1b}")
    s1 = s1b

    ctx.close(f"{letter}:")
    s2 = cd.stats()
    expect(s2["pending_atoms"] == 0, f"writes still unflushed on the disk after close: {s2}")
    expect(s2["flushes"] > s1["flushes"], f"close didn't flush the disk: {s1} -> {s2}")

    vm.detach("t9")

    # raw, on a container that never held a file system (so nothing mounts and writes on dismount):
    # one flush per blktest epoch, and no FUA for plain writes
    c = ctx.container("t9raw", luks2(), 128 * MiB)
    ctx.protect("t9raw", c.path)
    cd = ctx.cache_disk("t9raw", c.path)
    n = ctx.attach("t9raw", c.path, nbd=cd)
    vol, _, _ = ctx.open(f"disk{n}", PW, "--no-letter")
    s3 = cd.stats()
    out = ctx.blk(vol, ctx.seed, 5, 100, 4, 64, flags="--fresh")
    expect("BLKTEST_OK" in out, f"blktest failed:\n{out[-2000:]}")
    s4 = cd.stats()
    expect(s4["flushes"] - s3["flushes"] >= 5, f"5 volume flushes didn't reach the disk: {s3['flushes']} -> {s4['flushes']}")
    expect(s4["fua_writes"] == s3["fua_writes"], f"plain writes went to the disk as FUA (the cache isn't really on): {s3} -> {s4}")
    ctx.close(str(vol))
    expect(cd.stats()["pending_atoms"] == 0, "unflushed writes after close")


# ---------------------------------------------------------------------------
# T10 power cuts
# ---------------------------------------------------------------------------

@test("T10", "power cut with a volatile disk cache: raw volumes keep every acknowledged epoch; NTFS keeps every acknowledged file operation",
      reboots=True, verifier=False)
def t10(ctx):
    vm = ctx.vm
    payload = 128 * MiB
    for rnd, delay in enumerate((20, 45)):
        seed = ctx.seed * 10 + rnd
        c = ctx.pattern_container(f"t10_raw{rnd}", luks2(), payload, seed)
        ctx.protect(f"t10 raw {rnd}", c.path)
        cd = ctx.cache_disk(f"t10r{rnd}", c.path)
        n = ctx.attach(f"t10r{rnd}", c.path, nbd=cd)
        vol, _, _ = ctx.open(f"disk{n}", PW, "--no-letter")
        ack = f"{GUEST_DIR}\\t10_ack.txt"
        vm.ps(f"Remove-Item {ack} -ErrorAction SilentlyContinue")
        dev = f"\\\\?\\GLOBALROOT\\Device\\WinLuksVolume{vol}"
        pid = ctx.spawn_tool(f"{GUEST_DIR}\\blktest.exe run {dev} {seed} 100000 300 8 64 0 {ack} -", f"{GUEST_DIR}\\t10_out.txt")
        time.sleep(delay)
        expect(vm.alive(pid), "blktest stopped before the power cut:\n" + ctx.guest_text(f"{GUEST_DIR}\\t10_out.txt")[-1500:])
        res = vm.power_cut([cd], seed=seed)
        log(f"power cut {rnd}: {res}")
        expect(res[0]["applied"] + res[0]["dropped"] > 0, f"power cut {rnd} found no unflushed writes to lose: {res}")
        acked, _ = ctx.ack_count(ack)
        expect(acked > 0, "no epoch was acknowledged before the power cut")
        vm.detach(f"t10r{rnd}")
        cd.stop()
        out = os.path.join(WORK, c.name + "_dec.img")
        c.decrypt_to(out)
        sch = BlkSchedule(seed, payload, 4096, 300, 64, 0)
        problems = sch.check_after_crash(out, acked)
        expect(not problems, f"power cut {rnd}: acknowledged data lost or damaged (acked {acked}): {problems[:10]}")
        if res[0]["dropped"]:
            # control: the check must notice the writes the cut dropped from the next epoch
            control = sch.check_after_crash(out, acked + 1)
            expect(control, "control failed: claiming one more acknowledged epoch wasn't detected (the check is blind)")
        os.unlink(out)
        log(f"power cut {rnd}: {acked} acknowledged epochs intact")

    # NTFS: fsx journal with acknowledgements on C: (it writes ~10 MB/s and deletes little: room for minutes)
    c = ctx.container("t10_ntfs", luks2(), 1024 * MiB)
    ctx.protect("t10 ntfs", c.path)
    cd = ctx.cache_disk("t10n", c.path)
    n = ctx.attach("t10n", c.path, nbd=cd)
    letter = ctx.letter()
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    vm.ps(f"format {letter}: /FS:NTFS /Q /Y", timeout=900)
    jack = f"{GUEST_DIR}\\t10_jack.txt"
    vm.ps(f"Remove-Item {jack} -ErrorAction SilentlyContinue; New-Item -ItemType Directory {letter}:\\j | Out-Null")
    jseed = ctx.seed + 4242
    pid = ctx.spawn_tool(f"{GUEST_DIR}\\fsx.exe journal {letter}:\\j {jack} {jseed} 3600", f"{GUEST_DIR}\\t10_jout.txt")
    time.sleep(40)
    expect(vm.alive(pid), "fsx journal stopped before the power cut:\n" + ctx.guest_text(f"{GUEST_DIR}\\t10_jout.txt")[-1500:])
    res = vm.power_cut([cd], seed=jseed)
    log(f"NTFS power cut: {res}")
    n = vm.wait_disk("WLT10N")
    ack_text = ctx.guest_text(jack)
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    got = vm.guest_tree_hashes(f"{letter}:\\j")
    problems, nacked = journal_check(jseed, ack_text.replace("\r\n", "\n").replace("\n", "\r\n"), got)
    expect(nacked > 0, "no journal operation was acknowledged")
    expect(not problems, f"NTFS lost acknowledged operations ({nacked} acknowledged): {problems[:10]}")
    ctx.expect_chkdsk(letter)
    ctx.close(f"{letter}:")
    vm.detach("t10n")
    cd.stop()
    out = os.path.join(WORK, "t10_ntfs_dec.img")
    c.decrypt_to(out)
    ok, txt = ntfs_check(out)
    os.unlink(out)
    expect(ok, f"ntfsfix -n after the NTFS power cut:\n{txt[-2000:]}")
    log(f"NTFS power cut: {nacked} acknowledged operations intact")


# ---------------------------------------------------------------------------
# T11 removal
# ---------------------------------------------------------------------------

@test("T11", "USB removal: safe removal vetoed while busy, allowed when idle (Explorer showing it); surprise removal under load; re-plug and reopen")
def t11(ctx):
    vm = ctx.vm
    files = {"a.bin": gen_bytes(ctx.seed, 11, 777777)}
    ha = hashlib.sha256(files["a.bin"]).hexdigest()
    c = ctx.ntfs_container("t11", luks2(), 128 * MiB, files)
    ctx.protect("t11", c.path)
    n = ctx.attach("t11", c.path, removable=True)
    letter = ctx.letter()
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    holder = vm.hold_open(f"{letter}:\\held.txt")
    code, out, _ = vm.ps(f"& {GUEST_DIR}\\ejector.exe WLT11")
    expect("EJECT_VETOED" in out, f"safe removal wasn't vetoed with an open file:\n{out}")
    expect("active" in ctx.status(), "the volume went away although removal was vetoed")
    expect(ctx.sha(f"{letter}:\\a.bin") == ha, "volume unusable after a vetoed removal")
    vm.kill(holder)
    time.sleep(3)
    # an Explorer window on the drive doesn't count: it lets go on the disk's query-remove
    ctx.explorer_on(letter, "t11")
    code, out, _ = vm.ps(f"& {GUEST_DIR}\\ejector.exe WLT11")
    expect("EJECT_OK" in out, f"safe removal of an idle volume (Explorer showing it) failed:\n{out}")
    time.sleep(3)
    expect("no containers are open" in ctx.status(), "the volume survived the safe removal")
    vm.detach("t11")
    out_img = os.path.join(WORK, "t11_dec.img")
    c.decrypt_to(out_img)
    ok, txt = ntfs_check(out_img)
    os.unlink(out_img)
    expect(ok, f"NTFS not clean after a safe removal:\n{txt[-1500:]}")

    # surprise removal under raw write load
    payload = 128 * MiB
    seed = ctx.seed + 111
    cb = ctx.pattern_container("t11_raw", luks2(), payload, seed)
    ctx.protect("t11 raw", cb.path)
    n = ctx.attach("t11r", cb.path)
    vol, _, _ = ctx.open(f"disk{n}", PW, "--no-letter")
    ack = f"{GUEST_DIR}\\t11_ack.txt"
    vm.ps(f"Remove-Item {ack} -ErrorAction SilentlyContinue")
    dev = f"\\\\?\\GLOBALROOT\\Device\\WinLuksVolume{vol}"
    pid = ctx.spawn_tool(f"{GUEST_DIR}\\blktest.exe run {dev} {seed} 100000 300 8 64 0 {ack} -", f"{GUEST_DIR}\\t11_out.txt")
    time.sleep(20)
    vm.detach("t11r")
    time.sleep(10)
    expect(not vm.alive(pid), "blktest still running after the disk vanished")
    expect("no containers are open" in ctx.status(), "volume not torn down after surprise removal")
    acked, _ = ctx.ack_count(ack)
    out_img = os.path.join(WORK, "t11_raw_dec.img")
    cb.decrypt_to(out_img)
    problems = BlkSchedule(seed, payload, 4096, 300, 64, 0).check_after_crash(out_img, acked)
    os.unlink(out_img)
    expect(not problems, f"acknowledged data damaged by the surprise removal (acked {acked}): {problems[:10]}")

    # surprise removal of a mounted NTFS volume with an open file, then re-plug
    n = ctx.attach("t11", c.path, removable=True)
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    holder = vm.hold_open(f"{letter}:\\held2.txt")
    vm.detach("t11")
    time.sleep(10)
    expect("no containers are open" in ctx.status(), "mounted volume not torn down after surprise removal")
    vm.kill(holder)
    n = ctx.attach("t11", c.path, removable=True)
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    expect(ctx.sha(f"{letter}:\\a.bin") == ha, "data damaged after surprise removal and re-plug")
    ctx.close(f"{letter}:")


# ---------------------------------------------------------------------------
# T12 reboot with open volumes
# ---------------------------------------------------------------------------

@test("T12", "reboot with open volumes: no hang, everything written is there, file systems are clean", reboots=True, verifier=False)
def t12(ctx):
    vm = ctx.vm
    tree = make_tree(os.path.join(WORK, "tree"), ctx.seed)
    vm.push_tree(os.path.join(WORK, "tree"), TREE_GUEST)
    cn = ctx.container("t12_ntfs", luks2(), 160 * MiB)
    cx = ctx.container("t12_exfat", luks1("aes-xts-plain64", 512), 160 * MiB)
    ctx.protect("t12 ntfs", cn.path)
    ctx.protect("t12 exfat", cx.path)
    nn = ctx.attach("t12n", cn.path)
    nx = ctx.attach("t12x", cx.path)
    ln, lx = ctx.letter(), ctx.letter()
    ctx.open(f"disk{nn}", PW, f"--letter {ln}")
    ctx.open(f"disk{nx}", PW, f"--letter {lx}")
    vm.ps(f"format {ln}: /FS:NTFS /Q /Y; format {lx}: /FS:exFAT /Q /Y", timeout=900)
    ctx.copy_tree(ln)
    ctx.copy_tree(lx)
    t0 = time.time()
    vm.reboot(timeout=900)
    log(f"reboot with 2 open volumes took {time.time() - t0:.0f} s")
    nn, nx = vm.wait_disk("WLT12N"), vm.wait_disk("WLT12X")
    ctx.open(f"disk{nn}", PW, f"--letter {ln}")
    ctx.open(f"disk{nx}", PW, f"--letter {lx}")
    for l in (ln, lx):
        code, out, _ = vm.ps(f"fsutil dirty query {l}:")
        expect("NOT Dirty" in out, f"{l}: is dirty after an orderly reboot: {out}")
        expect(not compare_trees(tree, vm.guest_tree_hashes(f"{l}:\\tree")), f"{l}: files differ after the reboot")
        ctx.expect_chkdsk(l)
    vm.winluks("close --all", timeout=300)
    vm.detach_all()
    host_verify_ntfs(cn, {"tree/" + k: v for k, v in tree.items()})
    host_verify_exfat(cx, {"tree/" + k: v for k, v in tree.items()})


# ---------------------------------------------------------------------------
# T13 security
# ---------------------------------------------------------------------------

@test("T13", "security: standard users can't control the driver or read the raw volume but can use files per ACL; ciphertext is exclusive")
def t13(ctx):
    vm = ctx.vm
    user, upw = "wltest", "WlTest-12345!"
    vm.ps(f"net user {user} '{upw}' /add /y 2>&1 | Out-Null; net localgroup 'Remote Management Users' {user} /add 2>&1 | Out-Null", timeout=120)
    # WinRM's root SDDL in this VM only admits administrators: let Remote Management Users in, as Enable-PSRemoting does
    vm.ps("$s = (Get-Item WSMan:\\localhost\\Service\\RootSDDL).Value; "
          "if ($s -notmatch ';;;RM\\)') { Set-Item WSMan:\\localhost\\Service\\RootSDDL -Value ($s -replace 'S:P', '(A;;GXGR;;;RM)S:P') -Force }",
          timeout=120)
    c = ctx.container("t13", luks2(), 128 * MiB)
    ctx.protect("t13", c.path)
    n = ctx.attach("t13", c.path)
    letter = ctx.letter()
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    vm.ps(f"format {letter}: /FS:NTFS /Q /Y; New-Item -ItemType Directory {letter}:\\shared, {letter}:\\private | Out-Null; "
          f"icacls {letter}:\\shared /grant 'Users:(OI)(CI)M' | Out-Null; "
          f"icacls {letter}:\\private /inheritance:r /grant 'Administrators:(OI)(CI)F' 'SYSTEM:(OI)(CI)F' | Out-Null; "
          f"Set-Content {letter}:\\private\\secret.txt 'secret'", timeout=900)

    uvm = VM(user=user, password=upw)
    code, out, err = uvm.ps("whoami; ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
                            ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)", timeout=120)
    expect(user in out and "False" in out, f"couldn't run as a standard user: {out} {err}")

    def try_open(path, access):
        code, out, err = uvm.ps(f"try {{ $f = [IO.File]::Open('{path}', 'Open', '{access}', 'ReadWrite'); $b = New-Object byte[] 4096; "
                                f"[void]$f.Read($b, 0, 4096); $f.Close(); 'OPENED' }} catch {{ 'DENIED ' + $_.Exception.Message }}", timeout=120)
        return out

    out = try_open("\\\\.\\WinLuks", "Read")
    expect("DENIED" in out, f"a standard user opened the control device: {out}")
    rc, out = uvm.winluks("version")
    expect(rc != 0, f"a standard user could talk to the driver: {out}")
    rc, out = uvm.winluks("close --all --force")
    expect(rc != 0 and "active" in ctx.status(), f"a standard user could close volumes: {out}")
    out = try_open(f"\\\\.\\{letter}:", "Read")
    expect("DENIED" in out, f"a standard user read the decrypted volume raw: {out}")
    code, out, err = uvm.ps(f"Set-Content {letter}:\\shared\\mine.txt 'user file'; Get-Content {letter}:\\shared\\mine.txt", timeout=120)
    expect("user file" in out, f"a standard user can't use a directory they're allowed into: {out} {err}")
    code, out, err = uvm.ps(f"Get-Content {letter}:\\private\\secret.txt -ErrorAction SilentlyContinue; 'DONE'", timeout=120)
    expect("secret" not in out, "a standard user read a file the ACL denies")
    code, out, err = uvm.ps(f"Get-ChildItem {letter}:\\ | Select-Object -ExpandProperty Name", timeout=120)
    expect("shared" in out, f"a standard user can't list the volume root: {out} {err}")

    # the ciphertext device is exclusive while open, even for administrators
    code, out, err = vm.ps(f"try {{ $f = [IO.File]::Open('\\\\.\\PhysicalDrive{n}', 'Open', 'ReadWrite', 'ReadWrite'); $f.Close(); 'OPENED' }} "
                           "catch { 'DENIED ' + $_.Exception.Message }", timeout=120)
    expect("DENIED" in out, f"an administrator opened the ciphertext disk for writing while it was unlocked: {out}")
    ctx.close(f"{letter}:")
    vm.ps(f"net user {user} /delete", timeout=60)


# ---------------------------------------------------------------------------
# T14 read-only and TRIM
# ---------------------------------------------------------------------------

@test("T14", "read-only (flag and write-protected media); TRIM off by default, translated correctly when allowed")
def t14(ctx):
    vm = ctx.vm
    files = {"ro.txt": b"read only\r\n", "big.bin": gen_bytes(ctx.seed, 14, 3 * MiB)}
    c = ctx.ntfs_container("t14", luks2(), 256 * MiB, files)
    ctx.protect("t14", c.path)
    letter = ctx.letter()

    # Windows doesn't mount an mkntfs-made NTFS read-only before it was mounted read-write
    # once (it initializes the log file then); that holds for any write-protected disk.
    n = ctx.attach("t14", c.path)
    vol, _, out = ctx.open(f"disk{n}", PW, f"--letter {letter} --readonly")
    log(f"read-only open of a never-mounted mkntfs volume: {out.strip()}")
    ctx.close(f"{letter}:")
    vol, _, out = ctx.open(f"disk{n}", PW, f"--letter {letter}")
    expect("NTFS" in out, f"NTFS not recognized: {out}")
    ctx.close(f"{letter}:")
    vm.detach("t14")
    whole = sha256_file(c.path)

    n = ctx.attach("t14", c.path)
    ctx.open(f"disk{n}", PW, f"--letter {letter} --readonly")
    expect("read-only" in ctx.status(), "status doesn't show read-only")
    code, out, err = vm.ps(f"Set-Content {letter}:\\new.txt 'x' -ErrorAction SilentlyContinue; Test-Path {letter}:\\new.txt", timeout=120)
    expect("False" in out, "wrote to a read-only volume")
    expect(ctx.sha(f"{letter}:\\ro.txt") == hashlib.sha256(files["ro.txt"]).hexdigest(), "read-only volume reads wrong")
    ctx.close(f"{letter}:")
    vm.detach("t14")
    expect(sha256_file(c.path) == whole, "the container changed although it was opened read-only")

    n = ctx.attach("t14", c.path, readonly=True)
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    expect("read-only" in ctx.status(), "write-protected media wasn't opened read-only")
    expect(ctx.sha(f"{letter}:\\big.bin") == hashlib.sha256(files["big.bin"]).hexdigest(), "write-protected volume reads wrong")
    ctx.close(f"{letter}:")
    vm.detach("t14")
    expect(sha256_file(c.path) == whole, "write-protected container changed")

    def zero_blocks(img):
        z = 0
        with open(img, "rb") as f:
            f.seek(DATA_OFFSET)
            while True:
                b = f.read(4 * MiB)
                if not b:
                    break
                a = np.frombuffer(b, dtype=np.uint8).reshape(-1, 4096)
                z += int((~a.any(axis=1)).sum())
        return z

    # TRIM: not passed through unless allowed
    for allow in (False, True):
        n = ctx.attach("t14", c.path, nvme=True)    # Windows doesn't TRIM USB bulk-only disks
        ctx.open(f"disk{n}", PW, f"--letter {letter}" + (" --allow-discards" if allow else ""))
        st = ctx.status()
        expect(("discards" in st) == allow, f"status: discards should be {'on' if allow else 'off'}")
        expect("no-TRIM-on-disk" not in st, f"the NVMe test disk doesn't offer TRIM:\n{st}")
        u0 = vm.blockstats("t14")["unmap_operations"]
        vm.ps(f"$b = New-Object byte[] 1048576; (New-Object Random 5).NextBytes($b); $f = [IO.File]::Create('{letter}:\\trimme.bin'); "
              f"for ($i = 0; $i -lt 64; $i++) {{ $f.Write($b, 0, $b.Length) }}; $f.Flush($true); $f.Close()", timeout=600)
        z_before = zero_blocks(c.path)
        # NTFS trims the freed clusters itself, some seconds after the delete. (A retrim with
        # defrag /L or Optimize-Volume isn't possible: storage management doesn't list our volumes.)
        vm.ps(f"Remove-Item {letter}:\\trimme.bin", timeout=120)
        trims = 0
        deadline = time.time() + (120 if allow else 45)
        while time.time() < deadline:
            time.sleep(5)
            m = re.search(r"(\d+) trims", ctx.status())
            trims = int(m.group(1)) if m else 0
            if allow and trims and vm.blockstats("t14")["unmap_operations"] > u0:
                time.sleep(10)      # NTFS may send the rest of the ranges in further requests
                break
        log(f"TRIM requests the volume passed down: {trims}")
        u1 = vm.blockstats("t14")["unmap_operations"]
        ctx.expect_chkdsk(letter)
        expect(ctx.sha(f"{letter}:\\big.bin") == hashlib.sha256(files["big.bin"]).hexdigest(), "data damaged by TRIM")
        ctx.close(f"{letter}:")
        vm.detach("t14")
        # (QEMU's NVMe device doesn't count deallocations in unmap_operations: the image shows them)
        z_after = zero_blocks(c.path)
        log(f"TRIM allowed={allow}: unmap operations {u0} -> {u1}, zero 4 KiB blocks in the image {z_before} -> {z_after}")
        if allow:
            expect(trims > 0, "TRIM was allowed but the volume passed none down")
            expect(z_after - z_before >= 64 * MiB // 4096 // 2,
                   f"the trimmed file's blocks weren't discarded on the disk ({z_before} -> {z_after} zero blocks)")
        else:
            expect(trims == 0, f"the volume passed {trims} TRIM requests down although discards weren't allowed")
            expect(u1 == u0 and z_after <= z_before, f"TRIM reached the disk although discards weren't allowed "
                                                      f"(unmaps {u0} -> {u1}, zero blocks {z_before} -> {z_after})")
    host_verify_ntfs(c, {k: hashlib.sha256(v).hexdigest() for k, v in files.items()})

    # the persistent allow-discards flag in the LUKS2 header
    ctx.rewrite_header(c.path, lambda js: js["config"].__setitem__("flags", ["allow-discards"]))
    n = ctx.attach("t14", c.path)
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    expect("discards" in ctx.status(), "the header's persistent allow-discards flag was ignored")
    ctx.close(f"{letter}:")


# ---------------------------------------------------------------------------
# T15 unload, T17 pagefile
# ---------------------------------------------------------------------------

@test("T15", "driver unload refused while a volume is open, works when idle; the driver reloads")
def t15(ctx):
    vm = ctx.vm
    c = ctx.container("t15", luks2(), 64 * MiB)
    ctx.protect("t15", c.path)
    n = ctx.attach("t15", c.path)
    vol, _, _ = ctx.open(f"disk{n}", PW, "--no-letter")
    code, out, _ = vm.ps("sc.exe stop winluks; \"RC=$LASTEXITCODE\"")
    expect("RC=0" not in out, f"sc stop unloaded the driver with a volume open:\n{out}")
    rc, out = vm.winluks("uninstall")
    expect(rc == 4, f"uninstall with a volume open: exit code {rc}, expected 4:\n{out}")
    expect("active" in ctx.status(), "the volume went away")
    ctx.close(str(vol))
    code, out, _ = vm.ps("sc.exe stop winluks; Start-Sleep 2; sc.exe query winluks")
    expect("STOPPED" in out, f"the idle driver didn't stop:\n{out}")
    code, out, _ = vm.ps("sc.exe start winluks; Start-Sleep 1; sc.exe query winluks")
    expect("RUNNING" in out, f"the driver didn't start again:\n{out}")
    rc, out = vm.winluks("version")
    expect(rc == 0 and "self-test passed" in out, f"after reload: {out}")
    ctx.open(f"disk{n}", PW, "--no-letter")
    ctx.close("--all")


@test("T17", "a paging file on an unlocked volume is refused")
def t17(ctx):
    vm = ctx.vm
    c = ctx.container("t17", luks2(), 128 * MiB)
    ctx.protect("t17", c.path)
    n = ctx.attach("t17", c.path)
    letter = ctx.letter()
    ctx.open(f"disk{n}", PW, f"--letter {letter}")
    vm.ps(f"format {letter}: /FS:NTFS /Q /Y", timeout=900)
    code, out, _ = vm.ps(f"& {GUEST_DIR}\\fsx.exe pagefile {letter}:\\pagefile.sys 64")
    expect("PAGEFILE_REFUSED" in out, f"a paging file was created on the unlocked volume:\n{out}")
    ctx.close(f"{letter}:")


@test("T18", "desktop: closing while Explorer shows the drive (Explorer lets go when the volume is locked)")
def t18(ctx):
    vm = ctx.vm
    c = ctx.ntfs_container("t18", luks2(), 64 * MiB, {"shown.txt": b"explorer\r\n"})
    ctx.protect("t18", c.path)
    n = ctx.attach("t18", c.path)
    letter = ctx.letter()

    def explorer_on_drive(folder):
        ctx.open(f"disk{n}", PW, f"--letter {letter}")
        ctx.explorer_on(letter, folder)

    # from session 0 the remove-pending broadcast doesn't reach Explorer: only the file
    # system's lock notification (through our target device relation) can make it let go
    explorer_on_drive("service")
    rc, out = vm.winluks(f"close {letter}:")
    expect(rc == 0, f"closing from a service session with Explorer on the drive failed (exit code {rc}):\n{out}")
    held = ctx.explorer_handles(letter)
    expect(held == 0, f"Explorer still holds {held} handle(s) on the closed drive")

    # from the user's desktop
    explorer_on_drive("desktop")
    rc = vm.run_interactive(f"{GUEST_DIR}\\winluks.exe close {letter}: > {GUEST_DIR}\\t18_close.txt 2>&1")
    out = ctx.guest_text(f"{GUEST_DIR}\\t18_close.txt")
    expect(rc == 0, f"closing from the desktop with Explorer on the drive failed (exit code {rc}):\n{out}")
    expect("no containers are open" in ctx.status(), "the volume is still open")
    vm.ps("Unregister-ScheduledTask -TaskName wlinteractive -Confirm:$false -ErrorAction SilentlyContinue")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def check_driver_log(log_text):
    bad = [l for l in log_text.splitlines() if re.search(r"self-test FAILED|differs from software|leak", l)]
    return bad


def run_tests(vm, selected, args, label=""):
    results = []
    for t in selected:
        name = t["name"] + label
        log(f"===== {name}: {t['title']}")
        ctx = Ctx(vm, args.seed + int(re.sub(r"\D", "", t["name"]) or 0) * 7919)
        dumps_before = set(vm.bugchecks())
        t0 = time.time()
        status, msg = "PASS", ""
        try:
            t["fn"](ctx)
        except Fail as e:
            status, msg = "FAIL", str(e)
        except Exception as e:
            status, msg = "ERROR", f"{e!r}\n{traceback.format_exc()}"
        try:
            if not vm.wait(900):
                raise RuntimeError("VM unreachable")
            problems = ctx.cleanup()
            new_dumps = sorted(set(vm.bugchecks()) - dumps_before)
            if new_dumps:
                analysis = vm.analyze_dump(new_dumps[-1].split(" ")[0])
                problems.append(f"BUGCHECK: {new_dumps}\n{analysis[-4000:]}")
            problems += [f"driver log: {l}" for l in check_driver_log(ctx.driver_log_text)]
            with open(os.path.join(WORK, f"driverlog_{name}.txt"), "w") as f:
                f.write(ctx.driver_log_text)
            if problems and status == "PASS":
                status, msg = "FAIL", "\n".join(problems)
            elif problems:
                msg += "\n" + "\n".join(problems)
        except Exception as e:
            status = "ERROR" if status == "PASS" else status
            msg += f"\ncleanup failed: {e!r}"
        if vm.boot_recoveries:
            msg += ("\n" if msg else "") + "boot recoveries (Windows Boot Manager, not our driver): " + "; ".join(vm.boot_recoveries)
            vm.boot_recoveries.clear()
        dt = time.time() - t0
        log(f"===== {name}: {status} ({dt:.0f} s)" + (f"\n{msg}" if msg else ""))
        results.append({"test": name, "title": t["title"], "status": status, "seconds": round(dt), "message": msg})
        with open(RESULTS, "w") as f:
            json.dump(results, f, indent=1)
        if status != "PASS" and not args.keep_going:
            break
    return results


def verifier(vm, on, flags=None, faults=None):
    if on:
        # faults: the low resources simulation's probability (1/10000), pool tags, applications and
        # minutes after boot before the first deliberate failure (the default delay is longer than a
        # short test takes). One command: /faults alone resets the flags, /flags alone the faults.
        extra = f" /faults {faults}" if faults else ""
        vm.ps(f"verifier /flags {flags}{extra} /driver winluks.sys", timeout=120)
    else:
        vm.ps("verifier /reset", timeout=120)
    vm.reboot()
    code, out, _ = vm.ps("verifier /querysettings", timeout=120)
    log("verifier: " + " ".join(out.split())[:300])
    return out



# ---------------------------------------------------------------------------
# T19 sleep and hibernation
# ---------------------------------------------------------------------------

def volume_states(status_text):
    """{drive letter (or "-"): state} from "winluks status"."""
    res, state = {}, None
    for line in status_text.splitlines():
        m = re.match(r"volume \d+: (\w+)", line.strip())
        if m:
            state = m.group(1)
        m = re.match(r"drive:\s+(\S)", line.strip())
        if m and state:
            res[m.group(1)] = state
            state = None
    return res


POWER_KEY = r"HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power"


def set_hiberboot(vm, on):
    vm.ps(f"Set-ItemProperty -LiteralPath '{POWER_KEY}' -Name HiberbootEnabled -Type DWord -Value {1 if on else 0}", timeout=120,
          check=True)


@test("T19", "hibernation fail-safes: no opens while fast startup is on; before hibernation (also fast startup's hybrid "
      "shutdown) every volume is flushed, dismounted and its key wiped: not in memory when the machine is off, file "
      "systems complete and clean on the disk; Windows resumes; the containers reopen intact",
      reboots=True, verifier=False)
def t19(ctx):
    vm = ctx.vm
    code, out, _ = vm.ps(f"(Get-ItemProperty -LiteralPath '{POWER_KEY}').HiberbootEnabled", timeout=120)
    hiberboot_before = out.strip() != "0"
    code, out, _ = vm.ps("powercfg /hibernate on 2>&1 | Out-String; powercfg /a 2>&1 | Out-String -Width 200", timeout=300)
    avail = out.split("not available")[0]
    expect("Hibernate" in avail, f"the VM offers no hibernation (make start enables S4 in QEMU):\n{out}")
    s3 = "Standby (S3)" in avail
    if not s3:
        # Windows' Basic Display Adapter (the VM's only display driver) disables S3
        log("S3 isn't available in this VM (Windows: disabled by the display driver); testing hibernation only")
    try:
        t19_run(ctx, s3)
    finally:
        try:
            # hibernation off again (without it fast startup is off too), the setting as it was
            vm.ps("powercfg /hibernate off", timeout=300)
            set_hiberboot(vm, hiberboot_before)
        except Exception as e:
            log(f"couldn't restore the power settings: {e!r}")


def t19_run(ctx, s3):
    vm = ctx.vm
    tree = make_tree(os.path.join(WORK, "tree"), ctx.seed)
    vm.push_tree(os.path.join(WORK, "tree"), TREE_GUEST)
    exp = {"tree/" + k: v for k, v in tree.items()}
    cn = ctx.container("t19_ntfs", luks2(), 256 * MiB)
    cx = ctx.container("t19_exfat", luks1("aes-xts-plain64", 512), 160 * MiB)
    ctx.protect("t19 ntfs", cn.path)
    ctx.protect("t19 exfat", cx.path)
    keys = {"t19_ntfs": volume_key(cn.path, PW), "t19_exfat": volume_key(cx.path, PW)}
    nn = ctx.attach("t19n", cn.path, nvme=True)     # an internal disk
    nx = ctx.attach("t19x", cx.path)                # a USB disk
    ln, lx = ctx.letter(), ctx.letter()
    bugchecks = vm.bugchecks()
    dump = os.path.join(WORK, "t19_ram.elf")

    ctxdump = []

    def keys_in_memory(when):
        vm.dump_ram(dump)
        try:
            del ctxdump[:]
            return find_keys(dump, keys, ctxdump)
        finally:
            os.unlink(dump)


    # 1. fast startup on (Windows' default) with hibernation available: opens are refused,
    #    by the CLI before it asks for the passphrase, and by the driver itself
    set_hiberboot(vm, True)
    rc, out = vm.winluks(f"open disk{nn} --letter {ln}", passphrase=PW)
    expect(rc == 5 and "fast startup is on" in out and "Enter passphrase" not in out,
           f"open with fast startup on: exit code {rc}, expected 5 and the fast startup message:\n{out}")
    rc, out = vm.winluks(f"open disk{nn} --letter {ln}", passphrase=PW, env={"WINLUKS_TEST_SKIP_POWER_CHECK": "1"})
    expect(rc == 5 and "fast startup is on" in out,
           f"the driver opened a container with fast startup on: exit code {rc}:\n{out}")
    expect("no containers are open" in ctx.status(), "a volume is open after the refusals")
    found = keys_in_memory("refused opens")
    expect(not found, f"the volume key of the refused open is still in memory: {found}\n" + "\n".join(ctxdump))

    # 2. fast startup off: opens work
    set_hiberboot(vm, False)
    ctx.open(f"disk{nn}", PW, f"--letter {ln}")
    ctx.open(f"disk{nx}", PW, f"--letter {lx}")
    vm.ps(f"format {ln}: /FS:NTFS /Q /Y; format {lx}: /FS:exFAT /Q /Y", timeout=900)

    def boot_time():
        code, out, _ = vm.ps("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')", timeout=120)
        return out.strip()

    def load_and_files(tag):
        """Files written just before the transition (nobody flushes them) and an fsx run on
        each volume while it happens: the closing has to flush the one and cut off the other."""
        ctx.copy_tree(ln, tag)
        ctx.copy_tree(lx, tag)
        text = f"written just before {tag}"
        vm.ps(f"[IO.File]::WriteAllText('{ln}:\\{tag}.txt', '{text}'); [IO.File]::WriteAllText('{lx}:\\{tag}.txt', '{text}')")
        pids = []
        for l in (ln, lx):
            vm.ps(f"Remove-Item {GUEST_DIR}\\t19_{l}_out.txt -ErrorAction SilentlyContinue")
            pids.append(ctx.spawn_tool(f"{GUEST_DIR}\\fsx.exe fsx {l}:\\fsx_{tag}.bin {ctx.seed} 1000000 8388608 {GUEST_DIR}\\t19_{l}_model.bin",
                                       f"{GUEST_DIR}\\t19_{l}_out.txt"))
        time.sleep(15)
        for pid in pids:
            expect(vm.alive(pid), "fsx ended before the power transition")
        return {f"{tag}/" + k: v for k, v in tree.items()}, {f"{tag}.txt": hashlib.sha256(text.encode()).hexdigest()}, pids

    # positive control: the search finds the keys of open volumes
    found = keys_in_memory("open")
    expect(set(found) == set(keys), f"the memory search doesn't find the keys of the open volumes ({found}): it would prove nothing")
    log(f"volume keys found in memory while open: {', '.join(f'{k}: {len(v)} place(s)' for k, v in found.items())}")

    def check_off(expected_n, expected_x, when):
        def f():
            found = keys_in_memory(when)
            expect(not found, f"volume keys are still in memory at the power-off after {when}: {found}\n" + "\n".join(ctxdump))
            log(f"{when}: no volume key in memory at the power-off")
            host_verify_ntfs(cn, expected_n, ignore=("fsx_",))
            host_verify_exfat(cx, expected_x, ignore=("fsx_",))
            log(f"{when}: both file systems are clean and complete on the disks while the machine is off")
        return f

    def after_resume(when, t_boot, pids):
        expect(boot_time() == t_boot, f"Windows booted afresh instead of resuming after {when}")
        st = ctx.status()
        expect("no containers are open" in st, f"volumes are open after {when}:\n{st}")
        expect("closed before Windows went to sleep or hibernated" in st, f"status doesn't say why the volumes closed:\n{st}")
        log_text = vm.winluks("log", timeout=120)[1]
        expect("may write the hibernation file: closing 2 volume(s)" in log_text, f"driver log:\n{log_text[-3000:]}")
        for pid in pids:
            vm.kill(pid)
        expect(vm.bugchecks() == bugchecks, f"crash dumps appeared: {vm.bugchecks()}")

    def reopen(expected_n, expected_x):
        ctx.open(f"disk{nn}", PW, f"--letter {ln}")
        ctx.open(f"disk{nx}", PW, f"--letter {lx}")
        for l, e in ((ln, expected_n), (lx, expected_x)):
            got = vm.guest_tree_hashes(f"{l}:\\")
            probs = compare_trees(e, got, ignore=("fsx_", "System Volume Information"))
            expect(not probs, f"{l}: files differ after reopening: {probs[:10]}")
            ctx.expect_chkdsk(l)

    # 3. hibernation (S4) under load
    t_boot = boot_time()
    t1, f1, pids = load_and_files("s4")
    en, ex = dict(t1, **f1), dict(t1, **f1)
    vm.hibernate(at_poweroff=check_off(en, ex, "hibernation"))
    after_resume("hibernation", t_boot, pids)
    reopen(en, ex)
    log("S4: volumes closed before the hibernation file was written, data complete, Windows resumed, reopened intact")

    # 4. fast startup switched on while volumes are open: "shut down" is a hybrid shutdown
    #    (a hibernation of the kernel) and must close them the same way
    set_hiberboot(vm, True)
    t2, f2, pids = load_and_files("hybrid")
    en.update(t2, **f2)
    ex.update(t2, **f2)
    vm.hibernate(cmd="shutdown.exe /s /hybrid /t 0", at_poweroff=check_off(en, ex, "a hybrid shutdown"))
    # Kernel-Boot event 27: boot type 0 cold boot, 1 hybrid boot (fast startup). Windows decides
    # at boot whether it resumes the kernel; the closing was checked at the power-off above.
    code, out, _ = vm.ps("$e = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Boot'; Id=27} "
                         "-MaxEvents 1; \"BOOTTYPE=$($e.Properties[0].Value)\"", timeout=120)
    log(f"start after the hybrid shutdown: {'hybrid boot' if 'BOOTTYPE=1' in out else 'cold boot'} ({out.strip()})")
    st = ctx.status()
    expect("no containers are open" in st, f"volumes are open after the hybrid shutdown:\n{st}")
    if "BOOTTYPE=1" in out:
        log_text = vm.winluks("log", timeout=120)[1]
        expect(log_text.count("may write the hibernation file: closing 2 volume(s)") >= 2,
               f"the driver log doesn't show the volumes closed for the hybrid shutdown:\n{log_text[-3000:]}")
    for pid in pids:
        vm.kill(pid)
    expect(vm.bugchecks() == bugchecks, f"crash dumps appeared: {vm.bugchecks()}")
    set_hiberboot(vm, False)
    reopen(en, ex)
    log("hybrid shutdown: volumes closed first, data complete, reopened intact")

    # 4b. negative control: with hibernation off nothing can reach a hibernation file, so the
    #     driver leaves the volumes open over power transitions (with it on, it closes them
    #     before a shutdown as well), and their keys are in memory at the power-off. That the
    #     search finds nothing after a hibernation is the closing's doing, not the dump's.
    vm.ps("powercfg /hibernate off", timeout=300, check=True)

    def control():
        found = keys_in_memory("ordinary shutdown")
        expect(set(found) == set(keys), f"after an ordinary shutdown with open volumes the keys aren't in memory ({found}): "
               "the power-off checks would prove nothing")
        log("control: hibernation off, ordinary shutdown with open volumes: both keys are in memory at the power-off")
    vm.hibernate(cmd="shutdown.exe /s /t 0", at_poweroff=control)
    expect("no containers are open" in ctx.status(), "volumes are open after a restart")
    expect(vm.bugchecks() == bugchecks, f"crash dumps appeared: {vm.bugchecks()}")
    reopen(en, ex)
    log("ordinary shutdown with open volumes: flushed, reopened intact")

    # 5. sleep (S3), where the machine offers it: with hibernation on the volumes close (hybrid
    #    sleep writes the hibernation file); with it off they stay open
    if s3:
        vm.ps("powercfg /hibernate on", timeout=300, check=True)
        vm.suspend(seconds=20)
        expect("no containers are open" in ctx.status(), "volumes stayed open over a sleep with hibernation on")
        vm.ps("powercfg /hibernate off", timeout=300)
        reopen(en, ex)
        vm.suspend(seconds=20)
        st = volume_states(ctx.status())
        expect(st.get(ln) == "active" and st.get(lx) == "active", f"volumes closed over a sleep with hibernation off: {st}")
        log("S3: volumes closed with hibernation on, kept with it off")

    vm.winluks("close --all", timeout=300)
    expect("no containers are open" in ctx.status(), "volumes left open")
    vm.detach_all()
    host_verify_ntfs(cn, en, ignore=("fsx_",))
    host_verify_exfat(cx, ex, ignore=("fsx_",))



# ---------------------------------------------------------------------------
# T20 disks bigger than 2 TiB
# ---------------------------------------------------------------------------

T20_CONFIGS = [
    # name, luksFormat args, disk logical sector
    ("l2-xts512-4k", luks2("aes-xts-plain64", 512, 4096), 512),
    ("l2-xts256-512", luks2("aes-xts-plain64", 256, 512), 512),
    ("l2-essiv-4k-4kn", luks2("aes-cbc-essiv:sha256", 256, 4096), 4096),
    ("l2-xtsplain-4k", luks2("aes-xts-plain", 512, 4096), 512),      # 32-bit IVs: wrap at 2 TiB, as in dm-crypt
    ("l1-xts512", luks1("aes-xts-plain64", 512), 512),
]


@test("T20", "disks bigger than 2 TiB: data around byte 4 GiB, around sector 2^32 and at the end of a 3 TiB volume is "
      "encrypted as cryptsetup does (checked with OpenSSL); data the host wrote far out reads back; NTFS on a 3 TiB volume")
def t20(ctx):
    vm = ctx.vm
    payload = 3 * TiB
    two_tib = 1 << 41                      # 2^32 512-byte units
    # the oracle first: on images cryptsetup encrypted, OpenSSL decryption must give the plaintext
    # (and must not, from the wrong place: the check isn't blind)
    for i, (name, fmt, lsec) in enumerate(T20_CONFIGS):
        size, seed = 8 * MiB, ctx.seed + 2000 + i
        c = ctx.pattern_container("t20o_" + name.replace("-", "_"), fmt, size, seed)
        for off, ln in ((0, 64 * 1024), (3 * MiB, 128 * 1024), (size - 64 * 1024, 64 * 1024)):
            expect(c.decrypt_region(off, ln) == block_pattern(seed, off // 512, [0] * (ln // 512)),
                   f"oracle: OpenSSL disagrees with cryptsetup on {name} at {off}")
        expect(c.decrypt_region(0, 64 * 1024, base=c.sector) != block_pattern(seed, c.sector // 512, [0] * 128),
               f"oracle: blind on {name} (wrong IVs still decrypt)")
        os.unlink(c.path)
    log("oracle: OpenSSL decryption agrees with cryptsetup on every T20 configuration")
    for i, (name, fmt, lsec) in enumerate(T20_CONFIGS):
        seed = ctx.seed * 100 + 20 + i
        c = ctx.container("t20_" + name.replace("-", "_"), fmt, payload)
        ctx.protect("t20 " + name, c.path)
        sec = c.sector
        regions = [(0, 64 * 1024), (4 * GiB - 32 * 1024, 64 * 1024), (two_tib - 64 * 1024, 128 * 1024),
                   (two_tib + 5 * MiB, 64 * 1024), (payload - MiB, MiB)]
        regions = [(o - o % sec, l) for o, l in regions]
        # the read path, independently of the write path: the host puts data far out first
        host_off, host_len = 2 * TiB + 512 * GiB, 256 * 1024
        c.encrypt_region(host_off, block_pattern(seed + 1, host_off // 512, [0] * (host_len // 512)))
        n = ctx.attach("t20", c.path, sector=lsec)
        vol, _, out = ctx.open(f"disk{n}", PW, "--no-letter")
        if fmt[fmt.index("--cipher") + 1].endswith("-plain"):
            expect("repeats its IVs every 2 TiB" in out, f"{name}: no warning about the IVs that repeat past 2 TiB:\n{out}")
        st = ctx.status()
        expect(f"({payload} bytes" in st, f"{name}: the volume should be {payload} bytes:\n{st}")
        dev = f"\\\\?\\GLOBALROOT\\Device\\WinLuksVolume{vol}"
        code, out, _ = vm.ps(f"& {GUEST_DIR}\\blktest.exe region '{dev}' {seed + 1} 0 check {host_off} {host_len}", timeout=600)
        expect("BLKTEST_OK" in out, f"{name}: data the host encrypted at {host_off} reads back wrong:\n{out[-2000:]}")
        for off, ln in regions:
            for verb in ("write", "check"):
                code, out, _ = vm.ps(f"& {GUEST_DIR}\\blktest.exe region '{dev}' {seed} 3 {verb} {off} {ln}", timeout=600)
                expect("BLKTEST_OK" in out, f"{name}: region {off}+{ln} {verb} failed:\n{out[-2000:]}")
        code, out, _ = vm.ps(f"& {GUEST_DIR}\\blktest.exe edge '{dev}'", timeout=600)
        expect("BLKTEST_OK" in out, f"{name}: bounds checks on the 3 TiB volume failed:\n{out[-2000:]}")
        ctx.close(str(vol))
        vm.detach("t20")
        got = c.decrypt_region(host_off, host_len)
        expect(got == block_pattern(seed + 1, host_off // 512, [0] * (host_len // 512)), f"{name}: the host's data far out changed")
        for off, ln in regions:
            want = block_pattern(seed, off // 512, [3] * (ln // 512))
            got = c.decrypt_region(off, ln)
            if got != want:
                bad = next(k for k in range(0, ln, 512) if got[k:k + 512] != want[k:k + 512])
                raise Fail(f"{name}: region {off}+{ln} isn't encrypted as cryptsetup would: first bad unit at byte {off + bad} "
                           f"(512-byte unit {(off + bad) // 512})")
        if i == 0:
            # NTFS on the 3 TiB volume; it keeps a copy of its boot sector in the volume's last sector
            n = ctx.attach("t20", c.path, sector=lsec)
            letter = ctx.letter()
            ctx.open(f"disk{n}", PW, f"--letter {letter}")
            code, fout, _ = vm.ps(f"format {letter}: /FS:NTFS /Q /Y 2>&1 | Out-String; \"RC=$LASTEXITCODE\"", timeout=1800)
            expect("RC=0" in fout, f"{name}: format NTFS on 3 TiB failed:\n{fout[-2000:]}")
            vm.ps(f"Set-Content -LiteralPath {letter}:\\big.txt -Value 'on a 3 TiB volume'", timeout=120)
            ctx.expect_chkdsk(letter)
            ctx.close(f"{letter}:")
            vm.detach("t20")
            boot = c.decrypt_region(0, sec)
            backup = c.decrypt_region(payload - sec, sec)
            expect(boot[3:11] == b"NTFS    ", f"{name}: no NTFS boot sector at the start")
            expect(backup[:512] == boot[:512], f"{name}: the backup boot sector at the end of the 3 TiB volume isn't the boot sector")
        ctx.done_with(c.path)



# ---------------------------------------------------------------------------
# T21 performance
# ---------------------------------------------------------------------------

BENCHES = [("sequential 1 MiB QD8", "1024 1024 8"), ("random 4 KiB QD1", "128 4 1"), ("random 4 KiB QD32", "512 4 32")]


@test("T21", "performance: throughput through WinLUKS (AES-NI, XTS) compared with the same NVMe disk raw; logged, and "
      "a failure only below a quarter of the raw speed")
def t21(ctx):
    vm = ctx.vm
    raw_img = os.path.join(WORK, "t21_raw.img")
    sparse_file(raw_img, 2 * GiB)
    n = ctx.attach("t21r", raw_img, nvme=True)
    raw = {}
    for name, args in BENCHES:
        code, out, _ = vm.ps(f"& {GUEST_DIR}\\blktest.exe bench \\\\.\\PhysicalDrive{n} {args}{' random' if 'random' in name else ''}",
                             timeout=1800)
        m = re.search(r"write (\d+) MB/s, read (\d+) MB/s", out)
        expect(m, f"raw benchmark failed:\n{out[-1500:]}")
        raw[name] = (int(m.group(1)), int(m.group(2)))
    vm.detach("t21r")
    os.unlink(raw_img)
    c = ctx.container("t21", luks2("aes-xts-plain64", 512, 4096), 2 * GiB)
    ctx.protect("t21", c.path)
    n = ctx.attach("t21", c.path, nvme=True)
    vol, _, _ = ctx.open(f"disk{n}", PW, "--no-letter")
    dev = f"\\\\?\\GLOBALROOT\\Device\\WinLuksVolume{vol}"
    slow = []
    for name, args in BENCHES:
        code, out, _ = vm.ps(f"& {GUEST_DIR}\\blktest.exe bench '{dev}' {args}{' random' if 'random' in name else ''}", timeout=1800)
        m = re.search(r"write (\d+) MB/s, read (\d+) MB/s", out)
        expect(m, f"benchmark through WinLUKS failed:\n{out[-1500:]}")
        w, r = int(m.group(1)), int(m.group(2))
        rw, rr = raw[name]
        log(f"{name:22} raw: write {rw:5} MB/s, read {rr:5} MB/s | WinLUKS: write {w:5} MB/s ({100 * w // max(rw, 1)}%), "
            f"read {r:5} MB/s ({100 * r // max(rr, 1)}%)")
        if w * 4 < rw or r * 4 < rr:
            slow.append(name)
    ctx.close(str(vol))
    expect(not slow, f"WinLUKS is below a quarter of the raw disk's speed: {slow}")



# ---------------------------------------------------------------------------
# Microsoft's IFS test kit (IfsTest, from the HLK), differential
# ---------------------------------------------------------------------------

IFS_GUEST = "C:\\ifstest"
# The storage logo's arguments (ifstest_storagelogo.cmd) on every group, without /p (a paging
# file on the volume: WinLUKS refuses that by design, see T17). /r: the second volume some tests
# need; /u /U: the user ifscfg.exe creates.
IFS_ARGS = "/N 23456789AB /T /m /E -R /j /r C: -d \\Ntfs /u ifstest /U *rw53w52"

IFS_RUN_PS = r"""
$ErrorActionPreference = 'Continue'
Set-Location '%(dir)s'
Remove-Item -Force '%(dir)s\%(tag)s.*' -ErrorAction SilentlyContinue
$a = @('%(letter)s:') + ('%(args)s' -split ' ') + @('/n', '%(dir)s\%(tag)s.log')
$p = Start-Process -FilePath '%(dir)s\ifstest.exe' -ArgumentList $a -WorkingDirectory '%(dir)s' -PassThru -WindowStyle Hidden `
     -RedirectStandardOutput '%(dir)s\%(tag)s.out' -RedirectStandardError '%(dir)s\%(tag)s.err'
$null = $p.Handle
if (-not $p.WaitForExit(%(ms)d)) { Stop-Process -Id $p.Id -Force; "IFSTEST TIMEOUT" } else { "IFSTEST EXIT $($p.ExitCode)" }
"""


def ifs_parse(text):
    """{"Group:Test": ("PASS"|"FAIL"|"BLOCK"|"WARN", detail)} from an ntlog log of ifstest."""
    res = {}
    cur = None
    entry = None

    def finish(e):
        if not e:
            return
        sev, lines = e
        f = dict((m.group(1).strip(), m.group(2).strip()) for m in (re.match(r"^(\w[\w ]*?)\s*:(.*)$", l) for l in lines) if m)
        key = f"{f['Group']}:{f['Test']}" if "Group" in f and "Test" in f and f["Group"] != f["Test"] else cur
        if not key:
            return
        rank = {"PASS": 0, "WARN": 1, "BLOCK": 2, "FAIL": 3}
        state = {"SEV1": "FAIL", "SEV2": "FAIL", "SEV3": "FAIL", "ABORT": "FAIL", "BLOCK": "BLOCK", "WARN": "WARN"}.get(sev)
        if state and rank[state] > rank[res.get(key, ("PASS", ""))[0]]:
            res[key] = (state, " ".join(" ".join(lines).split())[:400])

    for line in text.splitlines():
        m = re.search(r"\+TEST\+(\w+)\s*:", line)
        if m:
            finish(entry)
            entry = None
            t = re.search(r"Status-Test: (\w+):(\w+)", line)
            if t:
                cur = f"{t.group(1)}:{t.group(2)}"
                res.setdefault(cur, ("PASS", ""))
            elif m.group(1) in ("SEV1", "SEV2", "SEV3", "ABORT", "BLOCK", "WARN"):
                entry = (m.group(1), [line[m.end():]])
        elif entry is not None:
            if line.startswith("WDKTUID"):
                finish(entry)
                entry = None
            else:
                entry[1].append(line)
    finish(entry)
    return res


@test("T22", "IfsTest (Microsoft's IFS test kit from the HLK; every group, the storage logo's settings) on NTFS on a "
      "WinLUKS volume, compared test by test with NTFS on a plain disk: nothing that passes on the plain disk may fail "
      "on WinLUKS; chkdsk and the host find the volume consistent afterwards", reboots=True, verifier=False)
def t22(ctx):
    vm = ctx.vm
    fetch_suite("fetch-ifstest.sh", "ifstest/kit/ntlog.dll")
    vm.push_tree(os.path.join(ROOT, "build", "ifstest", "kit"), IFS_GUEST)
    # what setupsystem.cmd does: save the security policy, create the test user and group, grant
    # the privileges, case-sensitive object names (needs a restart)
    vm.ps(f"Set-Location '{IFS_GUEST}'; secedit /export /cfg '{IFS_GUEST}\\secedit.inf' | Out-Null; & .\\ifscfg.exe", timeout=300, check=True)
    try:
        vm.reboot(timeout=900)
        lb, lw = ctx.letter(), ctx.letter()
        base_img = plain_ntfs_disk(ctx, "t22b", 2 * GiB, lb)
        c = ctx.container("t22", luks2(), 2 * GiB)
        ctx.protect("t22", c.path)
        n = ctx.attach("t22w", c.path)
        ctx.open(f"disk{n}", PW, f"--letter {lw}")
        vm.ps(f"format {lw}: /FS:NTFS /Q /Y /V:WINLUKS", timeout=900, check=True)
        bugchecks = vm.bugchecks()

        runs = {}
        for tag, letter in (("base", lb), ("winluks", lw)):
            t0 = time.time()
            code, out, err = vm.ps(IFS_RUN_PS % {"dir": IFS_GUEST, "tag": tag, "letter": letter, "args": IFS_ARGS,
                                                 "ms": 3 * 3600 * 1000}, timeout=3 * 3600 + 600)
            expect("IFSTEST EXIT" in out, f"ifstest on {letter}: didn't finish: {out.strip()} {err[-500:]}")
            text = ctx.guest_text(f"{IFS_GUEST}\\{tag}.log")
            with open(os.path.join(WORK, f"t22_{tag}.log"), "w") as f:
                f.write(text)
            runs[tag] = ifs_parse(text)
            states = [v[0] for v in runs[tag].values()]
            log(f"ifstest on {tag} ({letter}:): {len(states)} tests in {time.time() - t0:.0f} s, {out.strip().splitlines()[-1]}: "
                + ", ".join(f"{st} {states.count(st)}" for st in ("PASS", "WARN", "BLOCK", "FAIL")))
        base, mine = runs["base"], runs["winluks"]
        ok = ("PASS", "WARN")
        ok_base = {k for k, v in base.items() if v[0] in ok}
        expect(len(ok_base) >= 150, f"only {len(ok_base)} IfsTest tests pass on the plain disk: the comparison would prove little")
        for k in sorted(k for k in base if k not in ok_base):
            log(f"ifstest {k} fails on the plain disk too (not compared): {base[k][1][:200]}")
        regress = sorted(k for k in ok_base if mine.get(k, ("missing", ""))[0] not in ok)
        log(f"ifstest: passing on plain only: {len(regress)}, on WinLUKS only: {len([k for k in mine if mine[k][0] in ok and k not in ok_base])}")
        expect(vm.bugchecks() == bugchecks, f"crash dumps appeared: {vm.bugchecks()}")

        ctx.expect_chkdsk(lw)
        ctx.close(f"{lw}:", force=True)
        vm.detach_all()
        os.unlink(base_img)
        out = os.path.join(WORK, "t22_dec.img")
        c.decrypt_to(out)
        good, txt = ntfs_check(out)
        os.unlink(out)
        expect(good, f"ntfsfix -n finds the WinLUKS volume's NTFS damaged after IfsTest:\n{txt[-2000:]}")
        expect(not regress, "IfsTest tests that pass on a plain disk fail on WinLUKS (logs in "
               f"{WORK}/t22_*.log):\n" + "\n".join(f"{k}: {mine.get(k, ('missing', ''))[0]} {mine.get(k, ('', ''))[1][:300]}"
                                                    for k in regress[:40]))
    finally:
        # restoresystem.cmd and cleanup_storagelogo.cmd
        vm.ps("net user IFSTEST /delete; net localgroup IFSCHILD /delete; "
              "reg add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem' /v NtfsQuotaNotifyRate /t REG_DWORD /d 0xe10 /f; "
              "reg add 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel' /v obcaseinsensitive /t REG_DWORD /d 1 /f; "
              f"secedit /configure /db '{IFS_GUEST}\\secedit.sdb' /cfg '{IFS_GUEST}\\secedit.inf' /overwrite /quiet", timeout=600)
        vm.reboot(timeout=900)


# ---------------------------------------------------------------------------
# HLK DiskIO (the I/O engine of the HLK's Disk Stress and Disk Verification jobs)
# ---------------------------------------------------------------------------

HLK_GUEST = "C:\\hlkstorage"
# apv: alternating patterns 0xAA/0x55 written and verified; xv: random write and verify;
# sv: sequential write and verify. bfs (butterfly seeks) verifies nothing and doesn't end,
# but without it DiskIO 2.2.2098 makes an empty test case and moves no data: it runs last and
# is stopped when it starts. /t is per scenario.
DISKIO_SCENARIOS = "apv;xv;sv;bfs"
DISKIO_SECONDS = 120


@test("T24", "HLK DiskIO (the engine of the HLK's Disk Stress and Disk Verification jobs; it takes only PnP disks or "
      "shares, so through a loopback SMB share): alternating-pattern, random and sequential write-and-verify on NTFS on a "
      "WinLUKS volume at 64 KiB QD8 and 4 KiB QD32; no data corruption; chkdsk and the host find NTFS consistent")
def t24(ctx):
    vm = ctx.vm
    fetch_suite("fetch-hlk-storage.sh", "hlk-storage/bin/WTTlogcm.dll")
    vm.push_tree(os.path.join(ROOT, "build", "hlk-storage", "bin"), HLK_GUEST)
    ln = ctx.letter()
    cn = ctx.container("t24n", luks2("aes-xts-plain64", 512, 512), 1536 * MiB)
    ctx.protect(cn.name, cn.path)
    nn = ctx.attach("t24n", cn.path, nvme=True)
    ctx.open(f"disk{nn}", PW, f"--letter {ln}")
    vm.ps(f"format {ln}: /FS:NTFS /Q /Y /V:DISKIO", timeout=900, check=True)
    bugchecks = vm.bugchecks()

    problems = []
    vm.ps(f"$ErrorActionPreference = 'Stop'; Remove-SmbShare -Name wldiskio -Force -ErrorAction SilentlyContinue; "
          f"New-Item -ItemType Directory -Force {ln}:\\dio | Out-Null; "
          f"New-SmbShare -Name wldiskio -Path {ln}:\\dio -FullAccess Everyone | Out-Null", timeout=300, check=True)
    for i, (letter, what, args) in enumerate(((ln, "NTFS, 512-byte sectors", "/b 64KB /q 8"), (ln, "NTFS, 512-byte sectors", "/b 4KB /q 32"))):
        outf = f"{HLK_GUEST}\\diskio_{i}.txt"
        vm.run_interactive(f"cd /d {HLK_GUEST} && DiskIO.exe /d \\\\localhost\\wldiskio\\ {args} /t {DISKIO_SECONDS} "
                           f"/c {DISKIO_SCENARIOS} > {outf} 2>&1", wait=False)
        deadline = time.time() + 3 * DISKIO_SECONDS + 900
        while True:
            time.sleep(10)
            out = ctx.guest_text(outf)
            if "Start Test: Butterfly" in out or "Results:" in out or "Unhandled Exception" in out:
                break
            if time.time() > deadline:
                break
        vm.ps("Stop-Process -Name DiskIO -Force -ErrorAction SilentlyContinue", timeout=60)
        rc = "stopped at the butterfly seeks" if "Start Test: Butterfly" in out else "ended"
        out = ctx.guest_text(outf)
        passed = len(re.findall(r"Result: Pass", out))
        failed = re.findall(r"^.*(?:Result: Fail|Data corruption|mismatch|Unhandled Exception).*$", out, re.M | re.I)
        chosen = re.findall(r"^T\d+ (?:File|Choosing|Volume) .*$", out, re.M)
        log(f"DiskIO on {letter}: ({what}, {args}): exit {rc}, {passed} test step(s) passed, {len(failed)} failure line(s); "
            + "; ".join(l.strip()[:120] for l in chosen[:2]))
        bw = re.findall(r"Bandwidth: ([\d.]+) MB/s", out)
        if bw:
            log(f"  bandwidths (MB/s): {', '.join(f'{float(b):.0f}' for b in bw)}")
        moved = sum(int(b) for b in re.findall(r"(\d+) bytes transfered", out))
        log(f"  {moved >> 20} MiB moved")
        if moved < 1 << 30:
            failed.append(f"DiskIO moved only {moved} bytes")
        if failed or passed < 5:
            problems.append(f"{letter}: ({what}): {passed} passed; " + " | ".join(l.strip()[:300] for l in failed[:10])
                            + ("" if failed else f"\n{out[-2500:]}"))
    expect(vm.bugchecks() == bugchecks, f"crash dumps appeared: {vm.bugchecks()}")
    vm.ps(f"Remove-SmbShare -Name wldiskio -Force; Get-ChildItem {ln}:\\dio -ErrorAction SilentlyContinue | Remove-Item -Force", timeout=300)
    ctx.expect_chkdsk(ln)
    ctx.close(f"{ln}:")
    vm.detach_all()
    out = os.path.join(WORK, "t24_dec.img")
    cn.decrypt_to(out)
    good, txt = ntfs_check(out)
    os.unlink(out)
    expect(good, f"ntfsfix -n finds the NTFS volume damaged after DiskIO:\n{txt[-2000:]}")
    expect(not problems, "DiskIO found problems:\n" + "\n".join(problems))


# ---------------------------------------------------------------------------
# Third-party file system test suites, differential: NTFS on a plain disk vs NTFS on WinLUKS
# ---------------------------------------------------------------------------

FST_GUEST = "C:\\fstests"


def plain_ntfs_disk(ctx, ident, size, letter):
    """A disk without encryption, NTFS on one partition at letter (the baseline)."""
    img = os.path.join(WORK, ident + ".img")
    sparse_file(img, size)
    n = ctx.attach(ident, img)
    ctx.vm.ps(f"Get-Disk -Number {n} | Initialize-Disk -PartitionStyle MBR -PassThru | "
              f"New-Partition -UseMaximumSize -DriveLetter {letter} | "
              "Format-Volume -FileSystem NTFS -NewFileSystemLabel BASE -Confirm:$false | Out-Null", timeout=600, check=True)
    return img


def fetch_suite(script, marker):
    path = os.path.join(ROOT, "build", marker)
    if not os.path.exists(path):
        r = subprocess.run([os.path.join(ROOT, "tests", "thirdparty", script)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        expect(r.returncode == 0, f"{script} failed (it downloads the suite):\n{r.stdout.decode(errors='replace')[-2000:]}")


WINFSP_TESTS_PS = r"""
$ErrorActionPreference = 'Continue'
$exe = '%(dir)s\winfsp\winfsp-tests-x64.exe'
$work = '%(letter)s:\wfs'
New-Item -ItemType Directory -Force $work | Out-Null
$tests = & $exe --external --resilient --list
foreach ($t in $tests) {
  $t = $t.Trim(); if (-not $t) { continue }
  Remove-Item -Recurse -Force "$work\*" -ErrorAction SilentlyContinue
  $p = Start-Process -FilePath $exe -ArgumentList '--external', '--resilient', $t -WorkingDirectory $work -NoNewWindow -PassThru `
       -RedirectStandardOutput '%(dir)s\o.txt' -RedirectStandardError '%(dir)s\e.txt'
  if (-not $p.WaitForExit(180000)) { Stop-Process -Id $p.Id -Force; "RESULT $t TIMEOUT"; continue }
  $o = "$(Get-Content '%(dir)s\o.txt' -Raw)$(Get-Content '%(dir)s\e.txt' -Raw)"
  # a failed assertion ends the process (fail fast): the test's own "name.... OK" line decides
  if ($o -match ([regex]::Escape($t) + '\.+ OK')) { "RESULT $t OK" } else { $f = $o -replace '\s+', ' '; "RESULT $t FAIL " + $f.Substring(0, [Math]::Min(300, $f.Length)) }
}
"DONE"
"""

WINFSTEST_PS = r"""
$ErrorActionPreference = 'Continue'
$work = '%(letter)s:\wft'
New-Item -ItemType Directory -Force $work | Out-Null
Set-Location $work
$root = '%(dir)s\winfstest\t'
foreach ($f in Get-ChildItem $root -Recurse -Filter *.t | Sort-Object FullName) {
  $rel = $f.FullName.Substring($root.Length + 1).Replace('\', '/')
  $out = & '%(dir)s\python\python.exe' $f.FullName 2>&1
  foreach ($l in $out) {
    if ("$l" -match '^(not )?ok (\d+)(.*)$') { "TAP $rel $($Matches[2]) $(if ($Matches[1]) { 'FAIL' } else { 'OK' })$($Matches[3])" }
  }
  "FILE $rel $LASTEXITCODE"
}
"DONE"
"""


# WinFsp's fsx port: mixed cached and uncached I/O on big files with big operations; close and
# reopen at random; an extended attribute as the "file"; a named stream
FSX_RUNS = [
    ("cached+uncached", "-N 20000 -S 11 -C -F 4194304 -o 1048576"),
    ("reopen", "-N 10000 -S 12 -c 40"),
    ("ea", "-e -N 500 -S 13"),
    ("stream", "-f fsxstream -N 10000 -S 14"),
]

FSX_PS = r"""
$ErrorActionPreference = 'Continue'
$work = '%(letter)s:\fsx'
New-Item -ItemType Directory -Force $work | Out-Null
Set-Location $work
%(runs)s
"DONE"
"""


def fsx_runs(vm, letter):
    runs = "\n".join(
        f"Remove-Item -Force \"$work\\f_{name}*\" -ErrorAction SilentlyContinue\n"
        f"$o = & '{FST_GUEST}\\fsx\\fsx.exe' -q {args} f_{name} 2>&1 | Select-Object -Last 15\n"
        f"\"FSXRESULT {name} $LASTEXITCODE\"; if ($LASTEXITCODE) {{ $o | ForEach-Object {{ \"FSXOUT {name} $_\" }} }}"
        for name, args in FSX_RUNS)
    code, out, err = vm.ps(FSX_PS % {"letter": letter, "runs": runs}, timeout=7200)
    expect("DONE" in out, f"fsx didn't finish on {letter}:\n{out[-2000:]}\n{err[-1000:]}")
    res = {}
    for m in re.finditer(r"^FSXRESULT (\S+) (-?\d+)", out, re.M):
        detail = "\n".join(l[len("FSXOUT ") + len(m.group(1)) + 1:] for l in out.splitlines() if l.startswith(f"FSXOUT {m.group(1)} "))
        res[m.group(1)] = ("OK" if m.group(2) == "0" else "FAIL", detail)
    return res


def run_suite(vm, script, letter):
    code, out, err = vm.ps(script % {"dir": FST_GUEST, "letter": letter}, timeout=7200)
    expect("DONE" in out, f"the suite didn't finish on {letter}:\n{out[-2000:]}\n{err[-1000:]}")
    return out


@test("T23", "winfsp-tests, winfstest and WinFsp's fsx (third-party Win32/NT file system suites) on NTFS on a WinLUKS volume, compared "
      "test by test with NTFS on a plain disk: nothing that passes on the plain disk may fail on WinLUKS; chkdsk and the "
      "host find the volume consistent afterwards")
def t23(ctx):
    vm = ctx.vm
    fetch_suite("fetch-fstests.sh", "fstests/winfstest/winfstest.exe")
    for sub in ("winfsp", "winfstest", "python", "fsx"):
        vm.push_tree(os.path.join(ROOT, "build", "fstests", sub), f"{FST_GUEST}\\{sub}")
    # the embeddable Python only searches the paths its ._pth file lists
    vm.ps(f"$pth = Get-ChildItem '{FST_GUEST}\\python\\python3*._pth' | Select-Object -First 1; "
          f"Add-Content -LiteralPath $pth.FullName -Value '{FST_GUEST}\\winfstest'", check=True)
    lb, lw = ctx.letter(), ctx.letter()
    base_img = plain_ntfs_disk(ctx, "t23b", 1 * GiB, lb)
    c = ctx.container("t23", luks2(), 1 * GiB)
    ctx.protect("t23", c.path)
    n = ctx.attach("t23w", c.path)
    ctx.open(f"disk{n}", PW, f"--letter {lw}")
    vm.ps(f"format {lw}: /FS:NTFS /Q /Y /V:WINLUKS", timeout=900, check=True)

    def results(out, kind):
        res = {}
        if kind == "winfsp":
            for m in re.finditer(r"^RESULT (\S+) (OK|FAIL|TIMEOUT)(.*)$", out, re.M):
                res[m.group(1)] = (m.group(2), m.group(3).strip())
        else:
            for m in re.finditer(r"^TAP (\S+) (\d+) (OK|FAIL)(.*)$", out, re.M):
                res[f"{m.group(1)}#{m.group(2)}"] = (m.group(3), m.group(4).strip())
        return res

    problems = []
    for kind, script in (("winfsp", WINFSP_TESTS_PS), ("winfstest", WINFSTEST_PS), ("fsx", None)):
        if kind == "fsx":
            base, mine = fsx_runs(vm, lb), fsx_runs(vm, lw)
        else:
            base = results(run_suite(vm, script, lb), kind)
            mine = results(run_suite(vm, script, lw), kind)
        ok_base = {k for k, v in base.items() if v[0] == "OK"}
        ok_mine = {k for k, v in mine.items() if v[0] == "OK"}
        expect(len(ok_base) >= {"winfsp": 40, "winfstest": 200, "fsx": len(FSX_RUNS)}[kind], f"{kind}: only {len(ok_base)} tests pass on the plain disk: the comparison would prove little")
        regress = sorted(ok_base - ok_mine)
        for k in sorted(k for k in base if k not in ok_base):
            log(f"{kind} {k} fails on the plain disk too (not compared): {base[k][1][:300]}")
        log(f"{kind}: {len(base)} tests; plain NTFS passes {len(ok_base)}, WinLUKS NTFS passes {len(ok_mine)}; "
            f"passing on plain only: {len(regress)}, on WinLUKS only: {len(ok_mine - ok_base)}")
        for k in regress:
            problems.append(f"{kind} {k}: plain {base[k][0]}, WinLUKS {mine.get(k, ('missing', ''))[0]} {mine.get(k, ('', ''))[1][:200]}")

    ctx.expect_chkdsk(lw)
    ctx.close(f"{lw}:")
    vm.detach_all()
    os.unlink(base_img)
    out = os.path.join(WORK, "t23_dec.img")
    c.decrypt_to(out)
    ok, txt = ntfs_check(out)
    os.unlink(out)
    expect(ok, f"ntfsfix -n finds the WinLUKS volume's NTFS damaged after the suites:\n{txt[-2000:]}")
    expect(not problems, "tests that pass on a plain disk fail on WinLUKS:\n" + "\n".join(problems[:40]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only")
    ap.add_argument("--skip")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--no-deploy", action="store_true")
    ap.add_argument("--keep-going", action="store_true")
    ap.add_argument("--verifier", action="store_true")
    ap.add_argument("--seed", type=int, default=20261202)
    args = ap.parse_args()

    if args.list:
        for t in TESTS:
            print(f"{t['name']:5} {t['title']}")
        return 0

    selected = TESTS
    if args.only:
        want = set(args.only.split(","))
        selected = [t for t in TESTS if t["name"] in want]
    if args.skip:
        skip = set(args.skip.split(","))
        selected = [t for t in selected if t["name"] not in skip]

    os.makedirs(WORK, exist_ok=True)
    vm = VM()
    vm.start()
    vm.detach_all()
    if not args.no_deploy:
        log(vm.deploy().strip())

    t0 = time.time()
    if args.verifier:
        # standard flags + I/O verification + deadlock detection + DMA checks + security checks
        verifier(vm, True, "0x209BB")
        results = run_tests(vm, [t for t in selected if t["verifier"]], args, "+verifier")
        # randomized low-resources simulation: failures are allowed, crashes aren't
        verifier(vm, True, "0x209BF", faults="200 '\"\"' '\"\"' 1")
        results += run_lowres(vm, args)
        verifier(vm, False)
    else:
        results = run_tests(vm, selected, args)

    log("===== summary")
    for r in results:
        log(f"{r['test']:14} {r['status']:5} {r['seconds']:5} s  {r['title']}")
    bad = [r for r in results if r["status"] != "PASS"]
    for r in bad:
        if r.get("message"):
            log(f"{r['test']}: {r['message'][-3000:]}")
    log(f"{len(results) - len(bad)}/{len(results)} passed in {(time.time() - t0) / 60:.0f} min; results in {RESULTS}")
    return 1 if bad else 0


def lowres_failed_count(vm):
    """Driver Verifier's count of allocations it failed on purpose (low resources simulation)."""
    code, out, _ = vm.ps("verifier /query | Out-String -Width 200", timeout=120)
    m = re.search(r"allocations failed deliberately\s*:\s*(\d+)", out, re.I)
    if not m:
        log("verifier /query (no deliberate-failure counter found):\n" + out[-3000:])
    return (int(m.group(1)) if m else None), out


def run_lowres(vm, args):
    """Under the low-resources simulation allocations fail at random: opens may fail and I/O
    may return errors, but nothing may crash, hang or corrupt what was written successfully.
    The pass counts only if the simulation really failed allocations in the driver."""
    ctx = Ctx(vm, args.seed)
    t0 = time.time()
    status, msg = "PASS", ""
    dumps_before = set(vm.bugchecks())
    time.sleep(90)                          # the simulation's delay after boot (1 minute) is over
    try:
        c = ctx.ntfs_container("lowres", luks2(), 128 * MiB, {"x.bin": gen_bytes(1, 1, 1 << 20)})
        ctx.protect("lowres", c.path)
        n = ctx.attach("lowres", c.path)
        hx = hashlib.sha256(gen_bytes(1, 1, 1 << 20)).hexdigest()
        opened = forced = verified = 0
        expect_w = None
        reasons = {}
        for i in range(60):
            rc, out = vm.winluks(f"open disk{n} --letter P", passphrase=PW, timeout=300)
            if rc != 0:
                why = (out.strip().splitlines() or ["(no output)"])[-1][:160]
                reasons[why] = reasons.get(why, 0) + 1
                if "in use" in why:
                    # nothing of ours may hold the disk when no container is open
                    st = ctx.status()
                    if "no containers are open" in st:
                        raise Fail(f"round {i}: the disk is held although no container is open (a leaked handle):\n{out}")
                continue
            if "as P:" not in out:
                raise Fail(f"round {i}: the open succeeded without the drive letter it was asked for:\n{out}")
            opened += 1
            # What an earlier round wrote and flushed successfully must read back exactly now,
            # after a close and reopen (so from the disk, through the decryption): even after a
            # forced close, and while allocations keep failing. Reads may fail; never be wrong.
            code, out, _ = vm.ps(
                "$ErrorActionPreference = 'Stop'\n"
                "function Get-Sha($p) { $h = [Security.Cryptography.SHA256]::Create(); "
                "[BitConverter]::ToString($h.ComputeHash([IO.File]::ReadAllBytes($p))).Replace('-', '').ToLower() }\n"
                "try { \"X=$(Get-Sha 'P:\\x.bin')\" } catch { \"XFAIL: $($_.Exception.Message)\" }\n"
                "try { \"W=$(Get-Sha 'P:\\w.bin')\" } catch { \"WFAIL: $($_.Exception.Message)\" }\n"
                "$b = New-Object byte[] 4194304; (New-Object Random " + str(i) + ").NextBytes($b)\n"
                "try {\n"
                "  $fs = New-Object IO.FileStream('P:\\w.bin', 'Create', 'Write', 'None')\n"
                "  try { $fs.Write($b, 0, $b.Length); $fs.Flush($true) } finally { $fs.Dispose() }\n"
                "  \"WRITTEN=$([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '').ToLower())\"\n"
                "} catch { \"WRITEFAIL: $($_.Exception.Message)\" }", timeout=300)
            m = re.search(r"X=([0-9a-f]{64})", out)
            if m and m.group(1) != hx:
                raise Fail(f"x.bin reads back wrong under low resources (round {i})\n{out}")
            m = re.search(r"W=([0-9a-f]{64})", out)
            if m and expect_w and m.group(1) != expect_w:
                raise Fail(f"w.bin, written and flushed in an earlier round, reads back different (round {i})\n{out}")
            if m and expect_w:
                verified += 1
            if expect_w and re.search(r"WFAIL: .*(Could not find|cannot find)", out):
                raise Fail(f"w.bin, written and flushed in an earlier round, is gone after the reopen (round {i})\n{out}")
            for k in ("XFAIL", "WFAIL", "WRITEFAIL"):
                for line in re.findall(k + r": (.*)", out):
                    reasons[f"{k}: {line.strip()[:120]}"] = reasons.get(f"{k}: {line.strip()[:120]}", 0) + 1
            m = re.search(r"WRITTEN=([0-9a-f]{64})", out)
            # a failed write leaves w.bin in an unknown state: nothing to expect then
            expect_w = m.group(1) if m else None
            holder = vm.hold_open("P:\\held.txt", seconds=600) if i % 4 == 3 else None
            # a close can fail under the simulation (the container then stays open, which is
            # safe); retry as a user would, until it is closed
            for attempt in range(30):
                rc, cout = vm.winluks("close P: --force", timeout=300)
                if rc == 0 or "no containers are open" in ctx.status():
                    break
                why = "close: " + (cout.strip().splitlines() or ["(no output)"])[-1][:150]
                reasons[why] = reasons.get(why, 0) + 1
            else:
                raise Fail(f"round {i}: the container couldn't be closed in 30 attempts:\n{cout}")
            if holder:
                vm.kill(holder)
                forced += 1
        for why, k in sorted(reasons.items(), key=lambda x: -x[1]):
            log(f"low resources: {k} x {why}")
        failed, qout = lowres_failed_count(vm)
        log(f"low resources: {opened}/60 opens succeeded ({forced} forced closes with an open file); "
            f"{verified} flushed writes read back after a reopen; allocations failed deliberately: {failed}")
        if not failed:
            raise Fail("the low resources simulation failed no allocation: the pass would prove nothing\n" + qout[-2500:])
        if opened < 3 or verified < 1:
            raise Fail(f"too few opens ({opened}) or verified writes ({verified}) under the simulation: the pass would prove little")
        rc, out = vm.winluks(f"close --all --force", timeout=300)
    except Exception as e:
        status, msg = ("FAIL" if isinstance(e, Fail) else "ERROR"), f"{e!r}"
    vm.wait(900)
    problems = ctx.cleanup()
    new = sorted(set(vm.bugchecks()) - dumps_before)
    if new:
        problems.append(f"BUGCHECK: {new}\n{vm.analyze_dump(new[-1].split(' ')[0])[-4000:]}")
    if problems:
        status, msg = "FAIL", (msg + "\n" if msg else "") + "\n".join(problems)
    return [{"test": "lowres+verifier", "title": "low-resources simulation: open/write/verify/forced-close loops; "
             "allocations must really fail", "status": status, "seconds": round(time.time() - t0), "message": msg}]

if __name__ == "__main__":
    sys.exit(main())
