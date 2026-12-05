# winvol

> [!WARNING]
> **Disclaimer:** This project is a mad and dangerous experiment!
> I have never ever developed a file system in my whole life, but I
> wanted a way to access a LUKS encrypted disk from Windows without
> booting up a Linux kernel. So I have been doing what the kiddos did
> with that recently released triple A game: asking Claude to do it!
> And not merely asking: I put an agent in a sandbox with a VM and run it
> in an infinite loop so it can write and test drivers on its own.
>
> Everything is provided as is, with no warranty!
> It may corrupt your file system! Use at your own risk!
> Not affiliated with or endorsed by any company mentioned here.
>
> **WORK IN PROGRESS**

winvol is a collection of Windows storage drivers and a test environment. `make setup` installs Windows 11
unattended into a KVM virtual machine, and an integration suite in Go drives it from
Linux. The suite creates disks on the host, hot-plugs them into the VM, lets Windows use
them, and checks the results on the host with independent tools.

It tests [WinLUKS](https://github.com/pinting/winluks) (the `luks/` submodule), both the
LUKS layer on its own and NTFS and exFAT on WinLUKS or on a plain disk. The btrfs and ext4
drivers (`btrfs/`, `ext4/`) are next. [GOAL.md](GOAL.md) describes the environment and
every test.

Huge thanks to Matt Wu and KaHo Ng ([Ext2Fsd](https://github.com/matt-wu/Ext3Fsd)),
Grzegorz Kostka ([lwext4](https://github.com/gkostka/lwext4)), Bo Branten
([Ext4Fsd](https://github.com/bobranten/Ext4Fsd)), Mark Harmstone
([WinBtrfs](https://github.com/maharmstone/btrfs)), and everyone else who worked on the
Linux kernel, cryptsetup, and the Btrfs file system. None of this would be possible
without their work!

## Setup

```bash
git clone --recursive git@github.com:pinting/winvol.git && cd winvol
sudo apt-get install -y qemu-system-x86 qemu-utils ovmf swtpm swtpm-tools xorriso \
  gcc-mingw-w64-x86-64 cmake ninja-build osslsigncode openssl cryptsetup ntfs-3g exfatprogs \
  dosfstools fdisk gdisk 7zip msitools golang-go \
  clang libclang-rt-dev
make setup      # installs Windows from ./windows.iso (ISO=...) into vm/; FORCE=1 reinstalls
```

## Usage

```bash
make build      # luks/dist: the driver and its CLI; build/guest: the guest tools;
                # build/wltest, build/wlvm
make check      # host tests: the C unit tests, the harness' own, a short fuzzing run
make check FUZZ_SECONDS=1800                                 # fuzz longer
make test       # the integration tests in the VM: the LUKS layer and NTFS on WinLUKS
make test TEST_FLAGS="--layer luks"                          # the LUKS layer only
make test TEST_FLAGS="--layer fs --fs exfat --stack plain"   # exFAT on a plain disk
make test TEST_FLAGS="--fs all --stack luks,plain"           # everything
make test TEST_FLAGS="--only L3,F2 --keep-going"
make test TEST_FLAGS="--verifier --keep-going"               # under Driver Verifier
make start      # the VM in the background
make stop       # shuts it down
make clean
```

`build/wltest list` prints which tests a given selection will run. `build/wlvm ps "<command>"`
runs PowerShell in the guest. `build/wlvm` can also check the VM's state, press keys, take
screenshots, and power the VM down (see `build/wlvm --help`).

The VM's administrator account is `admin` (password `KvmTest123!`). WinRM listens on
127.0.0.1:5985, RDP on 127.0.0.1:3389, and VNC on 127.0.0.1:5900.

## Licence

LGPL-2.1-or-later, see [LICENSE](LICENSE).
