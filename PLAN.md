# winvol: a test environment for Windows storage drivers

## 1. Goal

Prove that a Windows storage driver is safe for daily use: data round-trips exactly,
flushes reach the disk, power cuts lose nothing that was acknowledged, removal, shutdown,
hibernation, low memory and Driver Verifier are handled, and nothing leaks. The driver
under test is [WinLUKS](https://github.com/pinting/winluks) (`luks/`, a submodule; its design is in
`luks/PLAN.md`).

Everything runs from a Linux host: a Windows 11 VM under KVM, disks made on the host and
hot-plugged into it, and results checked on the host with tools independent of the code
under test.

**Oracle independence.** Every container payload is encrypted and decrypted by
cryptsetup itself (offline `reencrypt`, rootless, with a known volume key under a
native `luksFormat` header), never by our code. File systems are made and checked by
independent tools as well: `mkntfs`, `ntfscp` and `ntfsfix` (ntfs-3g), 7-Zip,
`mkfs.exfat` and `fsck.exfat` (exfatprogs), a small exFAT reader, and Windows `format`
and `chkdsk`.

## 2. The VM

`make setup` installs Windows 11 from `windows.iso` into `vm/` without interaction:
`vm/unattend_src/autounattend.xml` partitions the disk and creates the `admin` account,
and `setup_verify.ps1` runs at the first logon (WinRM, RDP, no sleep timeouts) and reports
to the host over COM1. The installation runs with Secure Boot and a TPM 2.0 (swtpm); the
VM is then restarted without Secure Boot and with test signing on, so test-signed drivers
load. Automatic device encryption is off: a BitLocker system disk made boots after
simulated power cuts flaky.

`make start` and `make stop` run the VM, and the harness uses the same targets: QEMU with
KVM, q35, 6 vCPUs, 8 GiB, OVMF, the TPM, a writeback qcow2 system disk, an xHCI controller
and two PCIe root ports for hot-plugged USB and NVMe test disks. QMP is on `vm/qmp.sock`;
WinRM, RDP and VNC listen on 127.0.0.1 only. QEMU pauses instead of exiting when the guest
powers off or panics (the harness decides what happens next) and logs guest errors to
`vm/qemu.log`. S3 and S4 are enabled, and `WL_START_PAUSED=1 make start` starts the CPUs
stopped, so test disks can be plugged in before the firmware runs (resuming from
hibernation).

`build/wlvm` (`tests/cmd/wlvm`) controls the VM by hand: PowerShell in the guest, QMP,
keys, screenshots, the host audit.

## 3. Components

| Component | Where | Role |
|---|---|---|
| guest test tools | `tests/guest/` | `blktest.exe` (raw block patterns and a model log), `fsx.exe` (file exerciser, durability journal, fill, memory hog), `ejector.exe` (CM safe-removal request). Not shipped. |
| unit tests | `tests/unit/` | Crypto KATs, header parsing against about 50 cryptsetup-made headers, the detached-header device check, ASan/UBSan. |
| integration suite | `tests/` (Go: `cmd/wltest`, `internal/`, `suites/`) | End-to-end suite in the VM (§4). |
| fuzzing | `tests/fuzz/` | libFuzzer targets (ASan + UBSan) for what libluks reads from untrusted disks: the JSON parser, header parsing, unlocking with capped costs; seeded with the unit tests' images. |
| third-party suites | `tests/thirdparty/` | Fetch scripts for IfsTest and DiskIO (HLK), winfsp-tests, winfstest and WinFsp's fsx, each file pinned by hash, downloaded into `build/` on first use. Nothing third-party is committed. |

## 4. Test plan

**Layers.** Each test exercises one layer. The LUKS layer (L) uses the decrypted volume
raw, without a file system. The file system layer (F) runs per file system (NTFS, exFAT;
ext4 later) and per stack: the file system on WinLUKS, or on a plain disk without
encryption, which is the baseline for differential tests and shows whether a failure is
WinLUKS' or the file system's. Tests of WinLUKS' own lifecycle with a mounted file
system have no plain variant.

| # | Test | Proves |
|---|---|---|
| L1 | `list` finds containers on GPT Linux, GPT basic-data, MBR 0x83 and unpartitioned whole disks; `dump` matches `cryptsetup luksDump` | discovery |
| L2 | Wrong passphrase, wrong slot, key file with offset and size, Unicode; real KDF costs on extra slots (Argon2id 1 GiB x4 and 4 GiB x4, Argon2i 256 MiB, PBKDF2-SHA512 1M iterations), each found by searching all slots; unsupported (integrity, reencrypt, serpent, unknown requirement) and corrupted headers; the secondary header alone; a detached header | refusal paths, KDFs |
| L3 | **Raw block oracle.** `blktest` writes seeded patterns (sizes 1 sector to 8 MiB, random aligned offsets including the last sector; sync, overlapped QD32, unbuffered). It reads back and verifies, and rejects out-of-range and unaligned I/O. On the host, cryptsetup decrypts and the image is compared byte for byte with the model. Run on LUKS1 and LUKS2, 512 and 4096 B sectors, and every cipher; `blktest edge` on every configuration: bounds, sector-multiple offsets and lengths, buffers 1/3/8/16/511 bytes off alignment spanning pages (refused cleanly or exact, nothing written outside the buffer), single 16 and 64 MiB transfers | bit-exact dm-crypt compatibility, bounds |
| L4 | Parallel stress: 4 raw volumes of different formats × 8 writer threads each, plus a memory hog; each checked against its model in the guest and on the host | concurrency, forward progress |
| L5 | Flush propagation on a raw volume: every volume flush reaches the disk (flush counter of the cache disk below); plain writes don't become FUA; nothing is left unflushed after close | durability plumbing |
| L6 | Power cut with a **volatile disk cache** under raw load: the container sits on `internal/nbdcache`, an NBD disk that keeps writes in a cache until FLUSH/FUA and on a simulated power cut persists a random subset (any version) of the unflushed atoms. A plain QEMU reset would lose nothing (unflushed data is already in host memory), so it can't catch a missing flush. blktest epochs acknowledged after each flush must survive bit-exact, and a control check claiming one more epoch must fail | crash consistency |
| L7 | Surprise removal under raw write load (no bugcheck, I/O fails, volume torn down, acknowledged epochs intact); a raw handle vetoes safe removal; re-plug and reopen | PnP |
| L8 | Access control: a standard user can't open `\\.\WinLuks`, close volumes or raw-read the decrypted volume; the ciphertext device is exclusive while open | access control, header safety |
| L9 | Read-only open and write-protected media refuse raw writes, the image is unchanged; TRIM (blktest's raw DSM requests on NVMe): refused without discards, with discards the trimmed ranges, and only they, are deallocated; the header's persistent flag | flags |
| L10 | `sc stop` refused while a volume is open, works when idle; the driver reloads | unload |
| L11 | Disks over 2 TiB (3 TiB sparse images; LUKS1, LUKS2 XTS 512/4096-byte sectors, ESSIV on a 4Kn disk, and `plain` IVs that wrap at 2^32 like dm-crypt's): `blktest region` writes and checks patterns around byte 4 GiB, around 512-byte sector 2^32 and in the last MiB; the host decrypts those regions with its own sector crypto (checked against cryptsetup-encrypted images first: cryptsetup can only decrypt whole payloads), and encrypts a region far out that the guest must read back | 64-bit sector arithmetic |
| L12 | Performance: `blktest bench` (sequential 1 MiB QD8, random 4 KiB QD1 and QD32) on a raw NVMe disk and through WinLUKS on the same kind of disk; the numbers are logged, and below a quarter of the raw speed is a failure (serialized I/O, lost AES-NI) | usability |
| F1 | Interop: file systems made by the Linux tools (with files where they can add them: ntfscp) and by Windows `format`, on LUKS1/LUKS2, 512/4096-byte sectors, 512e and 4Kn disks; Windows verifies the host's files and writes a tree; `chkdsk` is clean; on the host the checker is clean and every file read back hashes equal | interop, file system consistency |
| F2 | `fsx`: buffered, unbuffered, write-through and memory-mapped I/O, truncate, sparse ranges; model compare after a remount and on the host | data path incl. paging I/O |
| F3 | Close semantics: busy refusal; forced close with open handles (later writes fail, no bugcheck); reopen is intact; repeated open/write/close cycles while I/O races the close | lifecycle |
| F4 | Flush propagation through the file system: `FlushFileBuffers` on files and write-through writes reach the disk; nothing is left unflushed after the dismount | durability plumbing |
| F5 | Power cut with the volatile disk cache under `fsx journal` (acknowledged durable file operations); reboot, remount, `chkdsk`; every acknowledged operation is present; the host's checker is clean (journaled file systems) | crash consistency |
| F6 | USB removal of a mounted file system: safe removal vetoed with an open file and allowed when idle (Explorer showing the drive); surprise removal with an open file; re-plug and reopen | PnP |
| F7 | Reboot and shutdown with containers open: no hang, data flushed | shutdown |
| F8 | File security: a standard user can use files per their ACLs and nothing else (file systems with ACLs) | access control |
| F9 | A file system on read-only and write-protected volumes (mounts, reads right, can't be written, the image is unchanged); the file system's own TRIM of freed clusters reaches the disk only with discards allowed; the header's persistent flag | flags |
| F10 | Pagefile creation on our volume is refused | paging safety |
| F11 | Closing from session 0 and from the desktop while Explorer shows the drive (Explorer's handles, proven with `fsx handles`, must not block the close) | desktop |
| F12 | Hibernation fail-safes: with fast startup on, `open` is refused by the CLI (before the passphrase) and by the driver (CLI check skipped); with it off, opens work; hibernation and then a hybrid shutdown (fast startup turned on while volumes are open) with fsx running and unflushed files: at the power-off the guest's memory is dumped and must not contain any 16-byte piece of either volume key (a positive control finds them while the volumes are open; a dump after the refused opens must not either), the host finds both file systems clean and complete; Windows resumes (S4) or hybrid-boots (Kernel-Boot event 27), the volumes are closed, `status` and the driver log say why, and the containers reopen intact with chkdsk clean. With S3 (not in this VM): closed over sleep with hibernation on, kept with it off | power transitions |
| F13 | A file system formatted on a 3 TiB volume: chkdsk clean, its structures at both ends (NTFS: the backup boot sector in the last sector; exFAT: both boot regions) where the host expects them | 64-bit sector arithmetic |
| F14 | IfsTest from the HLK (tests/thirdparty/fetch-ifstest.sh; ifscfg setup, restart, restore afterwards): every group, the storage logo's arguments without paging-file testing, on the file system on a plain disk and on WinLUKS; ntlog results parsed per test; every test that passes on the plain disk must pass on WinLUKS; chkdsk and the host's checker afterwards. In the WinRM session the Encryption group (no EFS keys) and the tests that start processes as the test user (Quotas, two Security tests) fail or are blocked on both disks, so they aren't compared | differential file system semantics |
| F15 | winfsp-tests (external mode, each test in its own process with a timeout), winfstest (secfs.test, built with MinGW-w64, its Python 2 harness ported mechanically) and secfs.test's fsx port (as WinFsp's CI runs it: cached+uncached, reopening, an EA, a named stream) on the file system on a plain disk and on WinLUKS; every test that passes on the plain disk must pass on WinLUKS; then chkdsk and the host's checker | differential file system semantics |
| F16 | HLK DiskIO (tests/thirdparty/fetch-hlk-storage.sh: DiskIO from the HLK's Device.Storage content, the WTT logging libraries from TAEF Tools, all pinned by hash), run on the desktop through a loopback SMB share (it takes only PnP disks or shares; a WinLUKS volume deliberately doesn't pretend to be a disk): apv/xv/sv write-and-verify at 64 KiB QD8 and 4 KiB QD32 (bfs is required for DiskIO to build a test case, and stopped when it starts); no corruption, chkdsk, the host's checker | HLK workload (cache-assisted) |
| F17 | Under Driver Verifier (standard flags + I/O verification + deadlock detection + DMA + security checks on winluks.sys) the suite's tests that don't restart the guest run again; then the low-resources simulation with open/write/verify/forced-close loops: failures are allowed, crashes, leaks and wrong data aren't, and the simulation must really have failed allocations; bugchecks are analyzed with `cdb` | kernel hygiene |

Every test also ends with the common checks: all volumes close, the idle driver unloads
(a leaked device object keeps it loaded), the protected LUKS headers are unchanged, the
driver log shows no self-test failure or leak, and no crash dump appeared.

## 5. Layout of the Go code

| Package | Role |
|---|---|
| `cmd/wltest` | the command line: selection (`--layer`, `--fs`, `--stack`, `--only`, `--skip`), `list`, `run`, `deploy`, `--verifier` |
| `cmd/wlvm` | the VM by hand: `wlvm ps` (PowerShell in the guest), `status`, `key`/`type`, `screen` (screendump + OCR), `powerdown`, `audit` (the host can run the VM and build) |
| `cmd/unitgen` | the unit tests' inputs: sector-cipher vectors, the driver's self-test vectors, the cryptsetup-made LUKS images and their manifest |
| `cmd/srcpatch` | adapts downloaded third-party sources (winfstest, WinFsp's fsx) to MinGW-w64 and Python 3 |
| `internal/harness` | test registry, expansion over file systems and stacks, the test context (`Ctx`: images, disks, guest commands, checks that fail the test), `Volume` (the stack abstraction), the runner (cleanup, leak and crash checks, results.json), deploy, Driver Verifier |
| `internal/vm` | the VM: QEMU lifecycle over QMP, boot recovery, hot-plug of USB/NVMe disks, power cuts, hibernation, memory dumps; the guest over WinRM (PowerShell, winluks.exe, processes, files, hashes, crash dumps) |
| `internal/winrm` | a WS-Management client (shells, commands, chunked stdin, streamed output) and PowerShell on top |
| `internal/qmp` | QEMU's machine protocol |
| `internal/kvmaudit` | runs a tiny real-mode guest on /dev/kvm; checks the host's tools and firmware |
| `internal/nbdcache` | an NBD disk with a volatile write cache, for power cuts that really lose unflushed writes |
| `internal/luks` | containers made by cryptsetup, decrypted by cryptsetup, header surgery, volume keys, the host's sector crypto (Go's AES, golang.org/x/crypto's XTS; checked against cryptsetup), key search in memory dumps |
| `internal/fs` | the file systems under test: host tools (make, check, read), layout checks, chkdsk tolerances, capabilities |
| `internal/pattern` | blktest's data pattern and schedule, fsx's journal model (bit-compatible with the guest tools) |
| `internal/image` | sparse images, regions, GPT/MBR disks, file trees |
| `internal/guesttools` | command lines and output of the guest tools |
| `suites/luks`, `suites/fs` | the tests |
## 6. The earlier Python suite

The suite was first written in Python (T1–T24, NTFS only, the layers mixed within
tests; removed, it is in the git history). The Go suite replaces it, test for test:

| Python | Go |
|---|---|
| T1, T2, T3, T13 (raw part), T15, T20 (raw part), T21 | L1, L2, L3, L8, L10, L11, L12 |
| T7 (raw volumes) | L4 |
| T9 | L5 (raw), F4 (file system) |
| T10 | L6 (raw), F5 (file system) |
| T11 | L7 (raw), F6 (file system) |
| T13 (ACL part) | F8 |
| T14 | L9 (raw), F9 (file system) |
| T5, T6, T8, T12, T17, T18, T19 | F1, F2, F3, F7, F10, F11, F12 |
| T20 (NTFS part) | F13 |
| T22, T23, T24 | F14, F15, F16 |
| low-resources pass | F17 |
