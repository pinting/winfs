// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package vm

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"winvol.test/internal/nbdcache"
	"winvol.test/internal/qmp"
	"winvol.test/internal/report"
)

// PowerCut cuts the power of the whole machine: the volatile-cache disks lose (some of)
// their unflushed writes, then QEMU (and the TPM emulator) are stopped and started again,
// the test disks are plugged back in, and Windows boots. Returns the crash summaries.
//
// The cut of the disks under test happens while the guest runs (from then on they fail
// every request, so nothing written later can be acknowledged). QEMU's "stop" flushes the
// system disk, which keeps C: consistent; it isn't under test. A fresh QEMU process is used
// rather than system_reset: after repeated warm resets the emulated TPM ends up in a state
// where Windows Boot Manager can't unlock the BitLocker-protected system disk (0xc000000f
// at the recovery screen) until QEMU and swtpm restart.
func (m *Machine) PowerCut(caches []*nbdcache.Server, seed uint64, p float64, timeout time.Duration) ([]nbdcache.CrashResult, error) {
	var res []nbdcache.CrashResult
	for i, c := range caches {
		res = append(res, c.Crash(seed+uint64(i), p))
	}
	disks, err := m.restart(false, func() {
		for _, c := range caches {
			c.PowerOn()
		}
	})
	if err != nil {
		return res, err
	}
	if !m.WaitBoot(timeout) {
		return res, fmt.Errorf("VM didn't come back after the power cut: %s", m.Diagnose("powercut"))
	}
	_, err = m.replug(disks, nil)
	return res, err
}

const suspendPS = "Add-Type -Namespace WL -Name Power -MemberDefinition " +
	"'[DllImport(\"powrprof.dll\")] public static extern bool SetSuspendState(bool hibernate, bool force, bool noWakeEvents);'\n" +
	"Start-Sleep 2\n[WL.Power]::SetSuspendState($false, $false, $false)\n"

// Suspend puts the guest to sleep (S3), as Start > Power > Sleep does, and wakes it after a while.
func (m *Machine) Suspend(asleep time.Duration) error {
	if _, err := m.Guest.Spawn("powershell -NoProfile -NonInteractive -EncodedCommand " + encodedCommand(suspendPS)); err != nil {
		return err
	}
	if st := m.WaitStatus(5*time.Minute, "suspended"); st != "suspended" {
		return fmt.Errorf("the guest didn't go to sleep (QEMU status %s): %s", st, m.Diagnose("sleep"))
	}
	report.Logf("guest asleep (S3) for %s", asleep)
	time.Sleep(asleep)
	if err := m.QMP("system_wakeup", nil, nil); err != nil {
		return err
	}
	if !m.Guest.Wait(10 * time.Minute) {
		return fmt.Errorf("the guest didn't wake up: %s", m.Diagnose("wake"))
	}
	return nil
}

// DumpRAM writes the guest's physical memory to path (an ELF core; the guest is paused meanwhile).
func (m *Machine) DumpRAM(path string) error {
	_ = os.Remove(path)
	abs, _ := filepath.Abs(path)
	return m.QMP("dump-guest-memory", qmp.Args{"paging": false, "protocol": "file:" + abs}, nil)
}

// Hibernation describes one S4 cycle.
type Hibernation struct {
	Command    string               // what the guest runs (default "shutdown.exe /h")
	AtPowerOff func() error         // QEMU still holds the guest's memory (paused at the power-off)
	WhileOff   func()               // QEMU is gone: images can be read on the host
	Keep       func(id string) bool // disks plugged back in before the firmware runs (nil: all)
}

// Hibernate: Windows saves its memory to hiberfil.sys and powers off. QEMU, paused at the
// power-off, runs AtPowerOff, is quit, WhileOff runs, QEMU starts again paused, the kept test
// disks are plugged in before the firmware runs (like disks that stayed connected), and
// Windows resumes. Returns the disks left out; an AtPowerOff failure is returned after the
// resume (so the test can clean up).
func (m *Machine) Hibernate(h Hibernation) (map[string]*Disk, error) {
	if h.Command == "" {
		h.Command = "shutdown.exe /h"
	}
	if _, err := m.Guest.Spawn(h.Command); err != nil {
		return nil, err
	}
	if st := m.WaitStatus(15*time.Minute, "shutdown"); st != "shutdown" {
		return nil, fmt.Errorf("the guest didn't hibernate (QEMU status %s): %s", st, m.Diagnose("hibernate"))
	}
	report.Logf("guest hibernated (S4) and powered off (%s)", h.Command)
	var failure error
	if h.AtPowerOff != nil {
		failure = h.AtPowerOff()
	}
	disks, err := m.restart(true, h.WhileOff)
	if err != nil {
		return nil, err
	}
	left, err := m.replug(disks, h.Keep)
	if err != nil {
		return nil, err
	}
	if err := m.QMP("cont", nil, nil); err != nil {
		return nil, err
	}
	if !m.WaitBoot(15 * time.Minute) {
		return nil, fmt.Errorf("the guest didn't resume from hibernation: %s", m.Diagnose("resume"))
	}
	return left, failure
}
