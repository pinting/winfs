// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"os"
	"strings"
	"time"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
	"winvol.test/internal/vm"
)

func init() {
	harness.Register(harness.Test{ID: "L7", Name: "surprise-removal", Layer: harness.LayerLUKS, Run: surpriseRemoval,
		Title: "surprise removal under raw write load: the volume is torn down, the writer gets errors, every acknowledged " +
			"epoch is on the disk; a program with the raw volume open keeps safe removal and a close without --force from going ahead"})
}

func surpriseRemoval(c *harness.Ctx) {
	const payload, ios, maxSectors = 128 * MiB, 300, 64
	seed := c.Seed + 111
	ct := c.PatternContainer("l7", luks.Default(), payload, seed)
	c.ProtectHeader(ct)
	n := c.Attach("l7", ct.Path, harness.DiskOpts{Removable: true})
	vol := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter").Volume

	// a program with the raw volume open (no file system to refuse the lock) vetoes safe
	// removal, and a close without --force; the volume stays usable
	holder := holdRaw(c, guesttools.VolumeDevice(vol), "l7")
	out := c.PS(c.Tool("ejector.exe")+" "+vm.SerialOf("l7"), 0).Stdout
	c.Expect(strings.Contains(out, "EJECT_VETOED"), "safe removal wasn't vetoed with the raw volume open:\n%s", out)
	c.Expect(strings.Contains(c.Status(), "active"), "the volume went away although the removal was vetoed")
	out = c.CloseRC(fmt.Sprint(vol), false, 4)
	c.Expect(strings.Contains(out, "in use"), "close of a raw volume in use: %s", out)
	c.Expect(strings.Contains(c.Status(), "active"), "the volume closed although a program had it open")
	c.G.Kill(holder)
	time.Sleep(2 * time.Second)
	checkPattern(c, "after a vetoed removal and close", vol, seed, payload)

	ack := c.Tool("l7_ack.txt")
	c.PS("Remove-Item "+ack+" -ErrorAction SilentlyContinue", 0)
	b := guesttools.BlkRun{Device: guesttools.VolumeDevice(vol), Seed: seed, Epochs: 100000, IOs: ios, Threads: 8, MaxSectors: maxSectors, AckLog: ack}
	pid := c.Spawn(c.Tool("blktest.exe")+" "+b.Args(), c.Tool("l7_out.txt"))
	time.Sleep(20 * time.Second)
	c.Detach("l7")
	time.Sleep(10 * time.Second)
	c.Expect(!c.G.Alive(pid), "blktest still running after the disk vanished")
	c.ExpectNoneOpen("the volume wasn't torn down after the surprise removal")
	acked := guesttools.LastAck(c.Text(ack))
	img := c.Decrypt(ct)
	defer os.Remove(img)
	problems, err := pattern.NewSchedule(seed, payload, 4096, ios, maxSectors, 0).CheckAfterCrash(img, acked, 0)
	c.Must(err, "checking")
	c.Expect(len(problems) == 0, "acknowledged data damaged by the surprise removal (acked %d): %v", acked, head(problems, 10))
	c.Logf("surprise removal: %d acknowledged epochs intact", acked)

	// plugged in again, it opens and reads
	n = c.Attach("l7", ct.Path, harness.DiskOpts{Removable: true})
	vol = c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter").Volume
	c.Close(fmt.Sprint(vol))
}
