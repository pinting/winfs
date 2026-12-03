// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
	"winvol.test/internal/vm"
)

func init() {
	harness.Register(harness.Test{ID: "L10", Name: "unload", Layer: harness.LayerLUKS, Run: unload,
		Title: "driver unload refused while a volume is open, works when idle; the driver reloads and opens again"})
}

func unload(c *harness.Ctx) {
	ct := c.Container("l10", luks.Default(), 64*MiB, "")
	c.ProtectHeader(ct)
	n := c.Attach("l10", ct.Path, harness.DiskOpts{})
	vol := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter").Volume
	out := c.PS(`sc.exe stop winluks; "RC=$LASTEXITCODE"`, 0).Stdout
	c.Expect(!strings.Contains(out, "RC=0"), "sc stop unloaded the driver with a volume open:\n%s", out)
	rc, out := c.Winluks("uninstall", vm.WinluksOpts{})
	c.Expect(rc == 4, "uninstall with a volume open: exit code %d, expected 4:\n%s", rc, out)
	c.Expect(strings.Contains(c.Status(), "active"), "the volume went away")
	c.Close(fmt.Sprint(vol))
	out = c.PS("sc.exe stop winluks; Start-Sleep 2; sc.exe query winluks", 0).Stdout
	c.Expect(strings.Contains(out, "STOPPED"), "the idle driver didn't stop:\n%s", out)
	out = c.PS("sc.exe start winluks; Start-Sleep 1; sc.exe query winluks", 0).Stdout
	c.Expect(strings.Contains(out, "RUNNING"), "the driver didn't start again:\n%s", out)
	rc, out = c.Winluks("version", vm.WinluksOpts{Timeout: time.Minute})
	c.Expect(rc == 0 && strings.Contains(out, "self-test passed"), "after reload: %s", out)
	c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter")
	c.Close("--all")
}
