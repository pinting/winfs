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
independent tools as well: `mkntfs`, `ntfscp`, `ntfscat` and `ntfsfix` (ntfs-3g),
`mkfs.exfat` and `fsck.exfat` (exfatprogs), and Windows `format` and `chkdsk`.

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

`vm/vm_ctl.py` (QMP, keys, screenshots), `vm/winrm_exec.py` (PowerShell in the guest) and
`vm/kvm_audit.py` (can the host run the VM) control it by hand.

## 3. Components

| Component | Where | Role |
|---|---|---|
| test tools | `tests/guest/` | `blktest.exe` (raw block patterns and a model log), `fsx.exe` (file exerciser, durability journal, fill, memory hog), `ejector.exe` (CM safe-removal request). |
| host tests | `tests/unit/` | Crypto KATs, header parsing against about 50 cryptsetup-made headers, ASan/UBSan. |
| VM tests | `tests/winluks_test.py`, `tests/winluks_testlib.py` | End-to-end suite (§4). |
| third-party suites | `tests/thirdparty/` | Fetch scripts for IfsTest and DiskIO (HLK), winfsp-tests, winfstest and WinFsp's fsx, each file pinned by hash, downloaded into `build/` on first use. Nothing third-party is committed. |

## 4. Test plan

| # | Test | Proves |
|---|---|---|
| T1 | `list` finds containers on GPT Linux, GPT basic-data, MBR 0x83 and unpartitioned whole disks; `dump` matches `cryptsetup luksDump` | discovery |
| T2 | Wrong passphrase, wrong slot, key file with offset and size, Unicode; real KDF costs on extra slots (Argon2id 1 GiB x4 and 4 GiB x4, Argon2i 256 MiB, PBKDF2-SHA512 1M iterations), each found by searching all slots; unsupported (integrity, reencrypt, serpent, unknown requirement) and corrupted headers; the secondary header alone; a detached header | refusal paths, KDFs |
| T3 | **Raw block oracle.** `blktest` writes seeded patterns (sizes 1 sector to 8 MiB, random aligned offsets including the last sector; sync, overlapped QD32, unbuffered). It reads back and verifies, and rejects out-of-range and unaligned I/O. On the host, cryptsetup decrypts and the image is compared byte for byte with the model. Run on LUKS1 and LUKS2, 512 and 4096 B sectors, and every cipher; `blktest edge` on every configuration: bounds, sector-multiple offsets and lengths, buffers 1/3/8/16/511 bytes off alignment spanning pages (refused cleanly or exact, nothing written outside the buffer), single 16 and 64 MiB transfers | bit-exact dm-crypt compatibility, bounds |
| T4 | Linux → Windows: NTFS made by `mkntfs`, a tree copied in by `ntfscp`; Windows verifies every hash | interop |
| T5 | Windows → Linux: Windows writes trees on NTFS and exFAT (Linux-made and Windows-formatted); `chkdsk` is clean; the host decrypts with cryptsetup, `ntfsfix -n` and `fsck.exfat -n` are clean, and the files extracted with `ntfscat`/7z hash equal | interop, file system consistency |
| T6 | `fsx` on NTFS and exFAT: buffered, unbuffered, write-through and memory-mapped I/O, truncate, sparse ranges; model compare after a remount | data path incl. paging I/O |
| T7 | Parallel stress: 4 volumes × several writers, plus a memory hog | concurrency, forward progress |
| T8 | Close semantics: busy refusal; forced close with open handles (later writes fail, no bugcheck); reopen is intact; repeated open/write/close cycles while I/O races the close | lifecycle |
| T9 | Flush propagation: `FlushFileBuffers` on our volume and on files reaches the disk (flush counter of the cache disk below); nothing is left unflushed after close | durability plumbing |
| T10 | Power cut with a **volatile disk cache**: the container sits on `tests/nbd_cache_server.py`, an NBD disk that keeps writes in a cache until FLUSH/FUA and on a simulated power cut persists a random subset (any version) of the unflushed atoms. A plain QEMU reset would lose nothing (unflushed data is already in host memory), so it can't catch a missing flush. Raw: blktest epochs acknowledged after each flush must survive bit-exact, and a control check claiming one more epoch must fail. NTFS: `fsx journal` with acks, reboot, reopen, `chkdsk`; every acknowledged operation is present | crash consistency |
| T11 | USB removal: safe removal vetoed with an open file and allowed when idle; surprise removal under write load (no bugcheck, I/O fails, volume torn down); re-plug and reopen | PnP |
| T12 | Reboot and shutdown with containers open: no hang, data flushed | shutdown |
| T13 | Security: a standard user can't open `\\.\WinLuks` or raw-read the decrypted volume, but can use files per their ACLs; the ciphertext device is exclusive while open; LUKS header bytes are unchanged after all tests | access control, header safety |
| T14 | Read-only open (and write-protected media); TRIM on/off: with discards off nothing reaches the disk, with discards on ranges are translated and the header survives | flags |
| T15 | `sc stop` refused while a volume is open, works when idle; the driver reloads | unload |
| T16 | The whole suite under Driver Verifier (standard flags + I/O verification + low-resources simulation on winluks.sys); scan for bugchecks and analyze dumps with `cdb` | kernel hygiene |
| T17 | Pagefile creation on our volume is refused | paging safety |
| T18 | Closing from session 0 and from the desktop while Explorer shows the drive (Explorer's handles, proven with `fsx handles`, must not block the close) | desktop |
| T19 | Hibernation fail-safes: with fast startup on, `open` is refused by the CLI (before the passphrase) and by the driver (CLI check skipped); with it off, opens work; hibernation and then a hybrid shutdown (fast startup turned on while volumes are open) with fsx running and unflushed files: at the power-off the guest's memory is dumped and must not contain any 16-byte piece of either volume key (a positive control finds them while the volumes are open; a dump after the refused opens must not either), the host finds both file systems clean and complete; Windows resumes (S4) or hybrid-boots (Kernel-Boot event 27), the volumes are closed, `status` and the driver log say why, and the containers reopen intact with chkdsk clean. With S3 (not in this VM): closed over sleep with hibernation on, kept with it off | power transitions |
| T20 | Disks over 2 TiB (3 TiB sparse images; LUKS1, LUKS2 XTS 512/4096-byte sectors, ESSIV on a 4Kn disk, and `plain` IVs that wrap at 2^32 like dm-crypt's): `blktest region` writes and checks patterns around byte 4 GiB, around 512-byte sector 2^32 and in the last MiB; the host decrypts those regions with OpenSSL (cryptsetup can only decrypt whole payloads; the OpenSSL decryption is checked against cryptsetup-encrypted images first), and encrypts a region far out that the guest must read back; NTFS formatted on a 3 TiB volume keeps its backup boot sector in the last sector | 64-bit sector arithmetic |
| T21 | Performance: `blktest bench` (sequential 1 MiB QD8, random 4 KiB QD1 and QD32) on a raw NVMe disk and through WinLUKS on the same kind of disk; the numbers are logged, and below a quarter of the raw speed is a failure (serialized I/O, lost AES-NI) | usability |
| T22 | IfsTest from the HLK (tests/thirdparty/fetch-ifstest.sh; ifscfg setup, restart, restore afterwards): every group, the storage logo's arguments without paging-file testing, on NTFS on a plain disk and on NTFS on a WinLUKS volume; ntlog results parsed per test; every test that passes on the plain disk must pass on WinLUKS; chkdsk and ntfsfix afterwards. In the WinRM session the Encryption group (no EFS keys) and the tests that start processes as the test user (Quotas, two Security tests) fail or are blocked on both disks, so they aren't compared | differential file system semantics |
| T23 | winfsp-tests (external mode, each test in its own process with a timeout) winfstest (secfs.test, built with MinGW-w64, its Python 2 harness ported mechanically) and secfs.test's fsx port (as WinFsp's CI runs it: cached+uncached, reopening, an EA, a named stream) run on NTFS on a plain USB disk and on NTFS on a WinLUKS volume of the same size; every test that passes on the plain disk must pass on WinLUKS; then chkdsk, and ntfsfix on the host-decrypted image | differential file system semantics |
| T24 | HLK DiskIO (tests/thirdparty/fetch-hlk-storage.sh: DiskIO from the HLK's Device.Storage content, the WTT logging libraries from TAEF Tools, all pinned by hash), run on the desktop through a loopback SMB share (it takes only PnP disks or shares; a WinLUKS volume deliberately doesn't pretend to be a disk) of NTFS on WinLUKS: apv/xv/sv write-and-verify at 64 KiB QD8 and 4 KiB QD32 (bfs is required for DiskIO to build a test case, and stopped when it starts); no corruption, chkdsk, ntfsfix | HLK workload (cache-assisted) |
