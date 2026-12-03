// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"strings"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
	"winvol.test/internal/vm"
)

func init() {
	harness.Register(harness.Test{ID: "L8", Name: "access", Layer: harness.LayerLUKS, Run: access,
		Title: "access control: standard users can't control the driver, close volumes or read the decrypted volume raw; the " +
			"ciphertext disk is exclusive while unlocked, even for administrators"})
}

func access(c *harness.Ctx) {
	u := c.StandardUser()
	ct := c.Container("l8", luks.Default(), 64*MiB, "")
	c.ProtectHeader(ct)
	n := c.Attach("l8", ct.Path, harness.DiskOpts{})
	letter := c.Letter()
	o := c.Open(fmt.Sprintf("disk%d", n), pw, "--letter "+letter)

	out := c.TryOpen(u, `\\.\WinLuks`, "Read")
	c.Expect(strings.Contains(out, "DENIED"), "a standard user opened the control device: %s", out)
	rc, out, err := u.Winluks("version", vm.WinluksOpts{})
	c.Must(err, "winluks as a standard user")
	c.Expect(rc != 0, "a standard user could talk to the driver: %s", out)
	rc, out, err = u.Winluks("close --all --force", vm.WinluksOpts{})
	c.Must(err, "winluks as a standard user")
	c.Expect(rc != 0 && strings.Contains(c.Status(), "active"), "a standard user could close volumes: %s", out)
	for _, p := range []string{`\\.\` + letter + ":", guesttools.VolumeDevice(o.Volume)} {
		out = c.TryOpen(u, p, "Read")
		c.Expect(strings.Contains(out, "DENIED"), "a standard user read the decrypted volume raw through %s: %s", p, out)
	}
	out = c.TryOpen(c.G, guesttools.VolumeDevice(o.Volume), "Read")
	c.Expect(strings.Contains(out, "OPENED"), "an administrator can't read the decrypted volume: %s", out)

	// the ciphertext disk is exclusive while unlocked: nobody writes under the volume's feet
	out = c.TryOpen(c.G, fmt.Sprintf(`\\.\PhysicalDrive%d`, n), "ReadWrite")
	c.Expect(strings.Contains(out, "DENIED"), "an administrator opened the ciphertext disk for writing while it was unlocked: %s", out)
	c.Close(letter + ":")
	out = c.TryOpen(c.G, fmt.Sprintf(`\\.\PhysicalDrive%d`, n), "ReadWrite")
	c.Expect(strings.Contains(out, "OPENED"), "the ciphertext disk stayed locked after close: %s", out)
}
