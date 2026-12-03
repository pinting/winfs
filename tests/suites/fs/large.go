// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
)

func init() {
	harness.Register(harness.Test{ID: "F13", Name: "large-volume", Layer: harness.LayerFS, Run: largeVolume,
		NoPlainWhy: "plain disks get an MBR, which ends at 2 TiB",
		Title: "a file system on a 3 TiB volume: format, write, chkdsk; its structures at both ends (e.g. NTFS's backup boot " +
			"sector in the last sector) are where the host expects them"})
}

func largeVolume(c *harness.Ctx) {
	const size = 3 * TiB
	v := c.NewVolume(harness.VolumeSpec{ID: "f13", Size: size, Format: luks.LUKS2("aes-xts-plain64", 512, 4096)})
	c.MustPS("Set-Content -LiteralPath "+v.Path("big.txt")+" -Value 'on a 3 TiB volume'", 2*time.Minute)
	c.ExpectChkdsk(v.Letter)
	v.Unmount()
	v.Unplug()
	c.Must(c.FS.VerifyLayout(v.HostRead, size, v.Container.Sector), "%s layout on the 3 TiB volume", c.FS.Windows())
	v.Done()
}
