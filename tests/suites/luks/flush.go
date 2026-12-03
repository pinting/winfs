// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
)

func init() {
	harness.Register(harness.Test{ID: "L5", Name: "flush", Layer: harness.LayerLUKS, Run: flush,
		Title: "flush propagation on a raw volume: every volume flush reaches the disk (a disk with a volatile write cache), " +
			"plain writes aren't turned into FUA writes, nothing is left unflushed after close"})
}

func flush(c *harness.Ctx) {
	// a container that never held a file system, so nothing mounts and writes on dismount
	ct := c.Container("l5", luks.Default(), 128*MiB, "")
	c.ProtectHeader(ct)
	cd := c.CacheDisk("l5", ct.Path, 4096)
	n := c.Attach("l5", ct.Path, harness.DiskOpts{Cache: cd})
	vol := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter").Volume
	s0 := cd.Stats()
	runBlk(c, "blktest", guesttools.BlkRun{Device: guesttools.VolumeDevice(vol), Seed: c.Seed, Epochs: 5, IOs: 100, Threads: 4,
		MaxSectors: 64, Flags: []string{"--fresh"}})
	s1 := cd.Stats()
	c.Expect(s1.Flushes-s0.Flushes >= 5, "5 volume flushes didn't reach the disk: %d -> %d", s0.Flushes, s1.Flushes)
	c.Expect(s1.FUAWrites == s0.FUAWrites, "plain writes went to the disk as FUA (the cache isn't really on): %+v -> %+v", s0, s1)
	c.Logf("5 epochs: flushes %d -> %d, FUA writes %d -> %d", s0.Flushes, s1.Flushes, s0.FUAWrites, s1.FUAWrites)
	c.Close(fmt.Sprint(vol))
	c.Expect(cd.Stats().PendingAtoms == 0, "unflushed writes after close: %+v", cd.Stats())
}
