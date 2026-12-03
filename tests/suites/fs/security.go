// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"strings"
	"time"

	"winvol.test/internal/harness"
)

func init() {
	harness.Register(harness.Test{ID: "F8", Name: "acl", Layer: harness.LayerFS, Run: aclTest, Plain: true, Needs: acls, NeedsWhat: "file ACLs",
		Title: "file security on the volume: a standard user can list it and use a directory the ACL opens to them, can't " +
			"read a file it denies them, and can't open the volume raw"})
}

func aclTest(c *harness.Ctx) {
	u := c.StandardUser()
	v := c.NewVolume(harness.VolumeSpec{ID: "f8", Size: 128 * MiB})
	l := v.Letter
	c.MustPS(fmt.Sprintf(`New-Item -ItemType Directory %[1]s:\shared, %[1]s:\private | Out-Null; `+
		`icacls %[1]s:\shared /grant 'Users:(OI)(CI)M' | Out-Null; `+
		`icacls %[1]s:\private /inheritance:r /grant 'Administrators:(OI)(CI)F' 'SYSTEM:(OI)(CI)F' | Out-Null; `+
		`Set-Content %[1]s:\private\secret.txt 'secret'`, l), 5*time.Minute)
	ps := func(script string) string {
		r, err := u.PS(script, 2*time.Minute)
		c.Must(err, "running as the standard user")
		return r.Stdout + r.Stderr
	}
	out := ps(fmt.Sprintf(`Set-Content %[1]s:\shared\mine.txt 'user file'; Get-Content %[1]s:\shared\mine.txt`, l))
	c.Expect(strings.Contains(out, "user file"), "a standard user can't use a directory they're allowed into: %s", out)
	out = ps(fmt.Sprintf(`Get-Content %s:\private\secret.txt -ErrorAction SilentlyContinue; 'DONE'`, l))
	c.Expect(!strings.Contains(out, "secret"), "a standard user read a file the ACL denies")
	out = ps(fmt.Sprintf(`Get-ChildItem %s:\ | Select-Object -ExpandProperty Name`, l))
	c.Expect(strings.Contains(out, "shared"), "a standard user can't list the volume root: %s", out)
	out = c.TryOpen(u, `\\.\`+l+":", "Read")
	c.Expect(strings.Contains(out, "DENIED"), "a standard user read the volume raw: %s", out)
	v.Unmount()
	v.Unplug()
	v.HostCheck()
	v.Done()
}
