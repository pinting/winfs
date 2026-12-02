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

A test environment for Windows storage drivers. `make setup` installs Windows 11
unattended into a KVM virtual machine, and a Python test suite drives it from Linux: it
makes disks on the host, hot-plugs them into the VM, lets Windows use them and checks the
result on the host with independent tools.

It tests [WinLUKS](https://github.com/pinting/winluks), the submodule in `luks/`.
[PLAN.md](PLAN.md) describes the environment and every test.

## Setup

```bash
git clone --recursive git@github.com:pinting/winvol.git && cd winvol
sudo apt-get install -y qemu-system-x86 qemu-utils ovmf swtpm swtpm-tools xorriso \
  gcc-mingw-w64-x86-64 cmake ninja-build osslsigncode openssl cryptsetup ntfs-3g exfatprogs \
  dosfstools fdisk gdisk 7zip python3-numpy python3-winrm python3-cryptography
make setup      # installs Windows from ./windows.iso (ISO=...) into vm/; FORCE=1 reinstalls
```

## Usage

```bash
make build      # luks/dist: the driver and its CLI; build/guest: the guest tools
make check      # host tests: the driver's crypto core and libluks against cryptsetup
make test       # the integration tests in the VM
make test TEST_FLAGS="--only T3,T10 --keep-going"
make test TEST_FLAGS="--verifier --keep-going"     # under Driver Verifier
make start      # the VM in the background
make stop       # shuts it down
make clean
```

`vm/winrm_exec.py "<command>"` runs PowerShell in the guest; `vm/vm_ctl.py` shows the VM's
state, presses keys and takes screenshots.

The VM's administrator is `admin` (password `KvmTest123!`); WinRM listens on
127.0.0.1:5985, RDP on 127.0.0.1:3389 and VNC on 127.0.0.1:5900.

## Licence

LGPL-2.1-or-later, see [LICENSE](LICENSE).
