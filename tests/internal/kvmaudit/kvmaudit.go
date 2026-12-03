// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

//go:build linux

// Package kvmaudit checks that the host can run the test VM and build WinLUKS: /dev/kvm
// really executes guest code, and the virtualization and cross-build tools are installed.
package kvmaudit

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"
)

const (
	kvmGetAPIVersion       = 0xAE00
	kvmCreateVM            = 0xAE01
	kvmGetVCPUMmapSize     = 0xAE04
	kvmCreateVCPU          = 0xAE41
	kvmSetUserMemoryRegion = 0x4020AE46
	kvmRun                 = 0xAE80
	kvmGetRegs             = 0x8090AE81
	kvmSetRegs             = 0x4090AE82
	kvmGetSregs            = 0x8138AE83
	kvmSetSregs            = 0x4138AE84

	exitIO  = 2
	exitHLT = 5

	sizeofRegs  = 144 // struct kvm_regs: 18 registers
	sizeofSregs = 312 // struct kvm_sregs
)

func ioctl(fd int, req uintptr, arg uintptr) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, arg)
	if e != 0 {
		return int(r), e
	}
	return int(r), nil
}

func bufArg(b []byte) uintptr { return uintptr(unsafe.Pointer(&b[0])) }

// RunGuest creates a VM with 4 KiB of memory and runs real-mode code that writes "OK" to
// port 0xE9 and halts. It returns what the guest wrote and whether it halted.
func RunGuest() (string, bool, error) {
	kvm, err := syscall.Open("/dev/kvm", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", false, err
	}
	defer syscall.Close(kvm)
	if v, err := ioctl(kvm, kvmGetAPIVersion, 0); err != nil || v != 12 {
		return "", false, fmt.Errorf("KVM API version %d (%v), want 12", v, err)
	}
	vm, err := ioctl(kvm, kvmCreateVM, 0)
	if err != nil {
		return "", false, fmt.Errorf("KVM_CREATE_VM: %w", err)
	}
	defer syscall.Close(vm)
	runSize, err := ioctl(kvm, kvmGetVCPUMmapSize, 0)
	if err != nil {
		return "", false, fmt.Errorf("KVM_GET_VCPU_MMAP_SIZE: %w", err)
	}

	mem, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_ANONYMOUS)
	if err != nil {
		return "", false, err
	}
	defer syscall.Munmap(mem)
	// mov al,'O'; out 0xe9,al; mov al,'K'; out 0xe9,al; hlt
	copy(mem, []byte{0xb0, 0x4f, 0xe6, 0xe9, 0xb0, 0x4b, 0xe6, 0xe9, 0xf4})
	region := make([]byte, 32) // struct kvm_userspace_memory_region
	binary.LittleEndian.PutUint64(region[16:], uint64(len(mem)))
	binary.LittleEndian.PutUint64(region[24:], uint64(bufArg(mem)))
	if _, err := ioctl(vm, kvmSetUserMemoryRegion, bufArg(region)); err != nil {
		return "", false, fmt.Errorf("KVM_SET_USER_MEMORY_REGION: %w", err)
	}

	vcpu, err := ioctl(vm, kvmCreateVCPU, 0)
	if err != nil {
		return "", false, fmt.Errorf("KVM_CREATE_VCPU: %w", err)
	}
	defer syscall.Close(vcpu)
	run, err := syscall.Mmap(vcpu, 0, runSize, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return "", false, err
	}
	defer syscall.Munmap(run)

	sregs := make([]byte, sizeofSregs)
	if _, err := ioctl(vcpu, kvmGetSregs, bufArg(sregs)); err != nil {
		return "", false, fmt.Errorf("KVM_GET_SREGS: %w", err)
	}
	// cs (the first segment): base 0, limit 0xffff, selector 0
	binary.LittleEndian.PutUint64(sregs[0:], 0)
	binary.LittleEndian.PutUint32(sregs[8:], 0xffff)
	binary.LittleEndian.PutUint16(sregs[12:], 0)
	if _, err := ioctl(vcpu, kvmSetSregs, bufArg(sregs)); err != nil {
		return "", false, fmt.Errorf("KVM_SET_SREGS: %w", err)
	}
	regs := make([]byte, sizeofRegs)
	if _, err := ioctl(vcpu, kvmGetRegs, bufArg(regs)); err != nil {
		return "", false, fmt.Errorf("KVM_GET_REGS: %w", err)
	}
	binary.LittleEndian.PutUint64(regs[16*8:], 0) // rip
	binary.LittleEndian.PutUint64(regs[17*8:], 2) // rflags (bit 1 is reserved, always set)
	if _, err := ioctl(vcpu, kvmSetRegs, bufArg(regs)); err != nil {
		return "", false, fmt.Errorf("KVM_SET_REGS: %w", err)
	}

	var out strings.Builder
	for i := 0; i < 10; i++ {
		if _, err := ioctl(vcpu, kvmRun, 0); err != nil {
			return out.String(), false, fmt.Errorf("KVM_RUN: %w", err)
		}
		switch reason := binary.LittleEndian.Uint32(run[8:]); reason {
		case exitIO: // struct kvm_run.io: direction, size, port, count, data_offset
			dir, port := run[32], binary.LittleEndian.Uint16(run[34:])
			off := binary.LittleEndian.Uint64(run[40:])
			if dir == 1 && port == 0xe9 && off < uint64(len(run)) {
				out.WriteByte(run[off])
			}
		case exitHLT:
			return out.String(), true, nil
		default:
			return out.String(), false, fmt.Errorf("unexpected KVM exit reason %d", reason)
		}
	}
	return out.String(), false, nil
}

var tools = []string{"qemu-system-x86_64", "qemu-img", "qemu-io", "swtpm", "swtpm_setup", "xorriso", "strings",
	"x86_64-w64-mingw32-gcc", "cmake", "ninja", "osslsigncode", "openssl", "cryptsetup", "go"}

var firmware = []string{"/usr/share/OVMF/OVMF_CODE_4M.secboot.fd", "/usr/share/OVMF/OVMF_CODE_4M.fd",
	"/usr/share/OVMF/OVMF_VARS_4M.ms.fd"}

// Audit prints what it checks to w and returns the failures.
func Audit(w io.Writer) []string {
	var failures []string
	fmt.Fprintln(w, "=== KVM & host tooling audit ===")
	for _, dev := range []string{"/dev/kvm", "/dev/net/tun"} {
		_, err := os.Stat(dev)
		rw := syscall.Access(dev, 6) == nil // R_OK|W_OK
		fmt.Fprintf(w, "device %s: exists=%v rw=%v\n", dev, err == nil, rw)
		if dev == "/dev/kvm" && !rw {
			failures = append(failures, "/dev/kvm is not readable and writable")
		}
	}
	got, halted, err := RunGuest()
	fmt.Fprintf(w, "raw KVM vCPU test: output=%q halted=%v err=%v\n", got, halted, err)
	if err != nil || got != "OK" || !halted {
		failures = append(failures, fmt.Sprintf("KVM doesn't run guest code: output %q, halted %v, %v", got, halted, err))
	}
	for _, p := range []string{"/sys/module/kvm_amd/parameters/nested", "/sys/module/kvm_intel/parameters/nested"} {
		if b, err := os.ReadFile(p); err == nil {
			fmt.Fprintf(w, "nested virtualization (%s): %s\n", p, strings.TrimSpace(string(b)))
			break
		}
	}
	for _, t := range tools {
		path, err := exec.LookPath(t)
		fmt.Fprintf(w, "tool %s: %s\n", t, path)
		if err != nil {
			failures = append(failures, "missing tool: "+t)
		}
	}
	for _, f := range firmware {
		_, err := os.Stat(f)
		fmt.Fprintf(w, "firmware %s: exists=%v\n", f, err == nil)
		if err != nil {
			failures = append(failures, "missing OVMF firmware: "+f)
		}
	}
	return failures
}
