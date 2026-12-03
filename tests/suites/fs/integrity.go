// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"os"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/report"
)

func init() {
	harness.Register(harness.Test{ID: "F1", Name: "interop", Layer: harness.LayerFS, Run: interop, Plain: true,
		Title: "interop: a file system the Linux tools made (with files, where they can add them) is read in Windows; one " +
			"Windows formatted is written there; chkdsk; both checked and read back on the host. LUKS1/LUKS2, 512/4096-byte " +
			"encryption sectors, 512e and 4Kn disks"})
	harness.Register(harness.Test{ID: "F2", Name: "fsx", Layer: harness.LayerFS, Run: fsxTest, Plain: true,
		Title: "fsx: buffered, unbuffered, write-through and mapped I/O, truncation and sparse ranges against a model; compared " +
			"after a remount, chkdsk, and read back on the host"})
	harness.Register(harness.Test{ID: "F7", Name: "reboot", Layer: harness.LayerFS, Run: reboot, Plain: true, Reboots: true,
		Title: "reboot with mounted volumes (USB and NVMe): no hang, everything written is there, file systems are clean " +
			"(not dirty, chkdsk, the host's checker)"})
}

func interop(c *harness.Ctx) {
	tree := c.PushTree()
	cases := []struct {
		id         string
		format     luks.Format
		diskSector int
		hostMade   bool
	}{
		{"a", luks.Default(), 512, true},
		{"b", luks.LUKS1("aes-cbc-essiv:sha256", 256, "sha256"), 512, false},
		{"c", luks.LUKS2("aes-xts-plain64", 512, 4096), 4096, false},
		{"d", luks.LUKS2("aes-xts-plain64", 256, 4096), 512, true},
	}
	files := hostFiles(c, fileSet(c, 9000, 0, 1, 4095, 4096, 65537, 1<<20, 5<<20+3))
	for _, k := range cases {
		what := fmt.Sprintf("%s (%s-made, %d-byte disk sectors", k.id, map[bool]string{true: "host", false: "Windows"}[k.hostMade], k.diskSector)
		if c.Stack.Encrypted() {
			what += ", " + k.format.String()
		}
		what += ")"
		c.Logf("F1 %s", what)
		spec := harness.VolumeSpec{ID: "f1" + k.id, Size: 160 * MiB, Format: k.format, DiskSector: k.diskSector, HostMade: k.hostMade}
		if k.hostMade {
			spec.HostFiles = files
		}
		v := c.NewVolume(spec)
		want := tree.Prefixed("tree")
		if k.hostMade && files != nil {
			expectFiles(c, v, files, what+": written by the host")
			want = image.Merge(want, files.Tree())
		}
		c.CopyTree(v.Letter, "tree")
		expectTree(c, v.Path("tree"), tree, what)
		c.ExpectChkdsk(v.Letter)
		v.Unmount()
		v.Unplug()
		v.HostVerify(want, "System Volume Information")
		v.Done()
	}
}

func fsxTest(c *harness.Ctx) {
	v := c.NewVolume(harness.VolumeSpec{ID: "f2", Size: 256 * MiB})
	model := fsx(c, v, "fsx.bin", c.Seed, 25000)
	v.Remount()
	h := c.SHA(model)
	c.Expect(c.SHA(v.Path("fsx.bin")) == h, "the file differs from fsx's model after a remount")
	c.ExpectChkdsk(v.Letter)
	v.Unmount()
	v.Unplug()
	img := v.PlainImage()
	defer os.Remove(img)
	c.HostCheckFS(img, "f2")
	got := c.HostReadFS(img)
	c.Expect(got["fsx.bin"] == h, "fsx.bin read on the host differs from the model")
	v.Done()
}

func reboot(c *harness.Ctx) {
	tree := c.PushTree()
	vols := []*harness.Volume{
		c.NewVolume(harness.VolumeSpec{ID: "f7u", Size: 160 * MiB}),
		c.NewVolume(harness.VolumeSpec{ID: "f7n", Size: 160 * MiB, NVMe: true, Format: luks.LUKS1("aes-xts-plain64", 512, "sha256")}),
	}
	for _, v := range vols {
		c.CopyTree(v.Letter, "tree")
	}
	t0 := time.Now()
	c.Must(c.VM.Reboot(15*time.Minute), "rebooting")
	c.Logf("reboot with %d mounted volumes took %.0f s", len(vols), time.Since(t0).Seconds())
	for _, v := range vols {
		v.Rediscover()
		v.Mount()
		out := c.PS(fmt.Sprintf("fsutil dirty query %s:", v.Letter), 0).Stdout
		c.Expect(strings.Contains(out, "NOT Dirty"), "%s: is dirty after an orderly reboot: %s", v.Letter, report.Tail(out, 300))
		expectTree(c, v.Path("tree"), tree, v.Letter+": after the reboot")
		c.ExpectChkdsk(v.Letter)
	}
	for _, v := range vols {
		v.Unmount()
		v.Unplug()
		v.HostVerify(tree.Prefixed("tree"), "System Volume Information")
		v.Done()
	}
}
