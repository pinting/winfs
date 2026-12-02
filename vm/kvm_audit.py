#!/usr/bin/python3
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
"""Audit KVM, virtualization tooling, and WinLUKS cross-build prerequisites."""

import ctypes
import fcntl
import importlib.util
import mmap
import os
import shutil
import struct
import sys

KVM_GET_API_VERSION = 0xAE00
KVM_CREATE_VM = 0xAE01
KVM_GET_VCPU_MMAP_SIZE = 0xAE04
KVM_CREATE_VCPU = 0xAE41
KVM_SET_USER_MEMORY_REGION = 0x4020AE46
KVM_RUN = 0xAE80
KVM_GET_REGS = 0x8090AE81
KVM_SET_REGS = 0x4090AE82
KVM_GET_SREGS = 0x8138AE83
KVM_SET_SREGS = 0x4138AE84

KVM_EXIT_IO = 2
KVM_EXIT_HLT = 5


def test_raw_kvm_execution():
    """Create a minimal KVM VM, map 4KB RAM, and execute 16-bit real-mode code."""
    kvm_fd = os.open("/dev/kvm", os.O_RDWR)
    api_ver = fcntl.ioctl(kvm_fd, KVM_GET_API_VERSION)
    assert api_ver == 12, f"Unexpected KVM API version: {api_ver}"

    vm_fd = fcntl.ioctl(kvm_fd, KVM_CREATE_VM, 0)
    vcpu_mmap_size = fcntl.ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0)

    mem_size = 4096
    mem = mmap.mmap(-1, mem_size, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    # Real-mode x86 at 0x0: out 0xe9 'O', out 0xe9 'K', hlt
    code = b"\xb0\x4f\xe6\xe9\xb0\x4b\xe6\xe9\xf4"
    mem[: len(code)] = code

    mem_addr = ctypes.addressof(ctypes.c_char.from_buffer(mem))
    region = struct.pack("IIQQQ", 0, 0, 0x0, mem_size, mem_addr)
    fcntl.ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, region)

    vcpu_fd = fcntl.ioctl(vm_fd, KVM_CREATE_VCPU, 0)
    run_map = mmap.mmap(vcpu_fd, vcpu_mmap_size, prot=mmap.PROT_READ | mmap.PROT_WRITE, flags=mmap.MAP_SHARED)

    sregs = bytearray(312)
    fcntl.ioctl(vcpu_fd, KVM_GET_SREGS, sregs, True)
    struct.pack_into("<QIH", sregs, 0, 0, 0xFFFF, 0)
    fcntl.ioctl(vcpu_fd, KVM_SET_SREGS, sregs)

    regs = bytearray(144)
    fcntl.ioctl(vcpu_fd, KVM_GET_REGS, regs, True)
    struct.pack_into("<QQ", regs, 16 * 8, 0x0, 0x2)
    fcntl.ioctl(vcpu_fd, KVM_SET_REGS, regs)

    io_chars = []
    halted = False
    for _ in range(10):
        fcntl.ioctl(vcpu_fd, KVM_RUN, 0)
        exit_reason = struct.unpack_from("<I", run_map, 8)[0]
        if exit_reason == KVM_EXIT_IO:
            direction, _, port, _, data_offset = struct.unpack_from("<BBHIQ", run_map, 32)
            if direction == 1 and port == 0xE9:
                io_chars.append(chr(run_map[data_offset]))
        elif exit_reason == KVM_EXIT_HLT:
            halted = True
            break
        else:
            raise RuntimeError(f"Unexpected KVM exit reason: {exit_reason}")

    run_map.close()
    os.close(vcpu_fd)
    mem.close()
    os.close(vm_fd)
    os.close(kvm_fd)
    return "".join(io_chars), halted


def main():
    print("=== KVM & Host Tooling Audit ===")
    failures = []

    for dev in ["/dev/kvm", "/dev/net/tun"]:
        exists = os.path.exists(dev)
        rw = os.access(dev, os.R_OK | os.W_OK) if exists else False
        print(f"Device {dev}: exists={exists}, rw={rw}")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        failures.append("/dev/kvm is not readable/writable")

    try:
        out, halted = test_raw_kvm_execution()
        print(f"Raw KVM vCPU test: output={out!r}, halted={halted}")
        if out != "OK" or not halted:
            failures.append(f"Unexpected KVM test result: {out!r}, halted={halted}")
    except Exception as e:
        print(f"Raw KVM vCPU test FAILED: {e}")
        failures.append(f"Raw KVM execution failed: {e}")

    for nested_path in ("/sys/module/kvm_amd/parameters/nested", "/sys/module/kvm_intel/parameters/nested"):
        if os.path.exists(nested_path):
            with open(nested_path) as f:
                print(f"Nested virt ({nested_path}): {f.read().strip()}")
            break

    required_tools = [
        "qemu-system-x86_64",
        "qemu-img",
        "swtpm",
        "swtpm_setup",
        "xorriso",
        "strings",
        "x86_64-w64-mingw32-gcc",
        "cmake",
        "ninja",
        "osslsigncode",
        "openssl",
    ]
    for cmd in required_tools:
        path = shutil.which(cmd)
        print(f"Tool {cmd}: {path}")
        if not path:
            failures.append(f"Missing required tool: {cmd}")

    required_fw = [
        "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd",
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_VARS_4M.ms.fd",
    ]
    for fw in required_fw:
        exists = os.path.exists(fw)
        print(f"Firmware {fw}: exists={exists}")
        if not exists:
            failures.append(f"Missing required OVMF firmware: {fw}")

    has_winrm = importlib.util.find_spec("winrm") is not None
    print(f"Python module winrm: {has_winrm}")
    if not has_winrm:
        failures.append("Missing Python module: winrm (python3-winrm)")

    if failures:
        print("\nAudit FAILED:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        sys.exit(1)

    print("Audit PASSED.")


if __name__ == "__main__":
    main()
