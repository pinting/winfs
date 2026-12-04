# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Dénes Tornyi
#
# make setup    install Windows from $(ISO) into vm/, unattended (FORCE=1 reinstalls)
# make start    start the VM (QEMU and swtpm in the background)
# make stop     shut it down
# make build    the drivers (luks/, ext4/), the guest tools and the test runner
# make check    host tests (FUZZ_SECONDS per fuzz target)
# make test     integration tests in the VM (TEST_FLAGS)
# make clean    remove the build outputs

# Each recipe runs as one bash script. Recipes call make, not $(MAKE): make -n would run
# a whole script that mentions $(MAKE).
SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.ONESHELL:
.SILENT:
.DEFAULT_GOAL := build

ISO ?= $(CURDIR)/windows.iso
TEST_FLAGS ?=
FUZZ_SECONDS ?= 20

VM := $(CURDIR)/vm
WLVM := $(CURDIR)/build/wlvm
VMCTL := $(WLVM)
PS := $(WLVM) ps
AUDIT := $(WLVM) audit
GO_TOOLS := build/wltest build/wlvm

# QEMU: q35 with KVM, OVMF, a TPM 2.0 (swtpm), an xHCI controller and PCIe root ports for hot-plugged
# test disks, S3/S4; QMP on vm/qmp.sock; WinRM, RDP and VNC on 127.0.0.1 only.
# $(call qemu,ARGS) starts swtpm and QEMU in the background. WL_START_PAUSED=1 starts the
# CPUs stopped (-S), so test disks can be plugged in before the firmware runs.
OVMF := -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M
INSTALL := -global driver=cfi.pflash01,property=secure,value=on $(OVMF).secboot.fd \
	-drive id=cd_win,if=none,file=$(ISO),media=cdrom,readonly=on -device ide-cd,drive=cd_win,bus=ide.2,bootindex=2 \
	-drive id=cd_unattend,if=none,file=$(VM)/autounattend.iso,media=cdrom,readonly=on -device ide-cd,drive=cd_unattend,bus=ide.3
define qemu
rm -f $(VM)/swtpm.sock $(VM)/qmp.sock $(VM)/qemu.pid $(VM)/swtpm.pid
swtpm socket --tpmstate dir=$(VM)/tpm --ctrl type=unixio,path=$(VM)/swtpm.sock --tpm2 --daemon \
	--pid file=$(VM)/swtpm.pid --log file=$(VM)/swtpm.log,level=1
for i in {1..30}; do [ -S $(VM)/swtpm.sock ] && break; sleep 0.1; done
[ -S $(VM)/swtpm.sock ] || { echo "swtpm did not start" >&2; exit 1; }
qemu-system-x86_64 -name winvol -enable-kvm -machine q35,smm=on,accel=kvm \
	-global ICH9-LPC.disable_s3=0 -global ICH9-LPC.disable_s4=0 \
	-cpu host,hv_relaxed,hv_spinlocks=0x1fff,hv_vapic,hv_time,hv_vpindex,hv_synic,hv_stimer,hv_reset \
	-smp 6,sockets=1,cores=6,threads=1 -m 8G $(1) -drive if=pflash,format=raw,unit=1,file=$(VM)/OVMF_VARS.fd \
	-chardev socket,id=chrtpm,path=$(VM)/swtpm.sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0 \
	-drive id=disk0,if=none,file=$(VM)/windows.qcow2,format=qcow2,cache=writeback -device ide-hd,drive=disk0,bus=ide.0,bootindex=1 \
	-netdev user,id=net0,hostfwd=tcp:127.0.0.1:3389-:3389,hostfwd=tcp:127.0.0.1:5985-:5985 -device e1000e,netdev=net0 \
	-vga std -usb -device usb-tablet -device qemu-xhci,id=xhci \
	-device pcie-root-port,id=rp1,chassis=1,slot=1 -device pcie-root-port,id=rp2,chassis=2,slot=2 \
	-display vnc=127.0.0.1:0 -qmp unix:$(VM)/qmp.sock,server=on,wait=off -serial file:$(VM)/serial.log -rtc base=utc \
	-msg timestamp=on -action shutdown=pause,panic=pause -D $(VM)/qemu.log -d guest_errors \
	-daemonize -pidfile $(VM)/qemu.pid $${WL_START_PAUSED:+-S} </dev/null 2>>$(VM)/qemu.stderr || {
	kill $$(cat $(VM)/swtpm.pid) 2>/dev/null; exit 1; }
endef

# $(stop_vm) defines the shell function stop_vm: an ACPI power-down, then quit, then kill.
define stop_vm
stop_vm() {
	pid=$$(cat $(VM)/qemu.pid 2>/dev/null || true)
	running() { [ -n "$$pid" ] && kill -0 $$pid 2>/dev/null; }
	if [ -S $(VM)/qmp.sock ]; then
		$(VMCTL) --sock $(VM)/qmp.sock powerdown >/dev/null 2>&1 || true
		for i in {1..45}; do running || break; sleep 1; done
	fi
	if running; then
		$(VMCTL) --sock $(VM)/qmp.sock quit >/dev/null 2>&1 || kill $$pid 2>/dev/null || true
		for i in {1..20}; do running || break; sleep 0.5; done
	fi
	kill $$(cat $(VM)/swtpm.pid 2>/dev/null) 2>/dev/null || true
	rm -f $(VM)/qemu.pid $(VM)/swtpm.pid $(VM)/qmp.sock $(VM)/swtpm.sock
	echo "VM stopped."
}
endef

.PHONY: build check test setup start stop clean $(if $(FORCE),$(VM)/.setup_done)

build: $(GO_TOOLS)
	make -C luks
	make -C ext4
	cmake -G Ninja -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc -DCMAKE_BUILD_TYPE=Release \
		-S tests/guest -B build/guest >/dev/null
	cmake --build build/guest

$(GO_TOOLS) &: $(shell find tests -name '*.go') tests/go.mod
	cd tests && go vet ./... && go build -o ../build/ ./cmd/wltest ./cmd/wlvm

check:
	WORK=$(CURDIR)/build/host_tests bash tests/unit/run_host_tests.sh
	(cd tests && go test ./...)
	FUZZ_OUT=$(CURDIR)/build/fuzz bash tests/fuzz/run_fuzz.sh $(FUZZ_SECONDS) $(CURDIR)/build/host_tests/images

test: build $(VM)/.setup_done
	build/wltest run $(TEST_FLAGS)

setup: $(VM)/.setup_done

$(VM)/.setup_done: | $(WLVM)
	$(AUDIT) >/dev/null
	[ -f "$(ISO)" ] || { echo "$(ISO) not found: put a Windows 11 ISO there or set ISO=" >&2; exit 1; }
	$(stop_vm)
	trap '[ $$? = 0 ] || { echo "Setup failed, stopping the VM." >&2; stop_vm; }' EXIT
	stop_vm >/dev/null
	rm -rf $(VM)/tpm $(VM)/windows.qcow2 $(VM)/OVMF_VARS.fd $(VM)/autounattend.iso $(VM)/serial.log
	mkdir -p $(VM)/tpm
	swtpm_setup --tpmstate $(VM)/tpm --tpm2 --overwrite >/dev/null
	cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd $(VM)/OVMF_VARS.fd
	qemu-img create -f qcow2 $(VM)/windows.qcow2 64G >/dev/null
	xorriso -as mkisofs -R -J -V AUTOUNATTEND -o $(VM)/autounattend.iso $(VM)/unattend_src >/dev/null 2>&1
	echo "Installing Windows unattended, with Secure Boot and a TPM (5-8 minutes)..."
	$(call qemu,$(INSTALL))
	for i in {1..10}; do sleep 1; $(VMCTL) key spc >/dev/null 2>&1 || true; done # boot from the DVD
	for i in {1..90}; do grep -aqs -- ---WIN11_KVM_READY_END--- $(VM)/serial.log && break; sleep 10; done
	grep -aqs -- ---WIN11_KVM_READY_END--- $(VM)/serial.log || { echo "Timed out waiting for Windows setup." >&2; exit 1; }
	strings $(VM)/serial.log | sed -n '/---WIN11_KVM_READY_BEGIN---/,/---WIN11_KVM_READY_END---/p'
	echo "Restarting without Secure Boot, with test signing on..."
	stop_vm >/dev/null
	$(call qemu,$(OVMF).fd)
	$(PS) --wait 90
	$(PS) 'bcdedit.exe /set testsigning on | Out-Null; if ($$LASTEXITCODE -ne 0) { throw "bcdedit failed" }; hostname; bcdedit.exe /enum "{current}" | Select-String testsigning'
	touch $@
	echo "VM ready."

start: $(VM)/.setup_done
	if [ -f $(VM)/qemu.pid ] && kill -0 $$(cat $(VM)/qemu.pid) 2>/dev/null; then echo "The VM is running."; exit 0; fi
	$(call qemu,$(OVMF).fd)
	echo "VM started: VNC 127.0.0.1:5900, RDP 127.0.0.1:3389, WinRM 127.0.0.1:5985"

stop: | $(WLVM)
	$(stop_vm)
	stop_vm

clean:
	rm -rf build
	make -C luks clean
	make -C ext4 clean
