// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"os"
	"time"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
	"winvol.test/internal/nbdcache"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
)

func init() {
	harness.Register(harness.Test{ID: "L6", Name: "power-cut", Layer: harness.LayerLUKS, Run: powerCut, Reboots: true,
		Title: "power cut with a volatile disk cache under raw write load: every acknowledged (flushed) epoch survives; the check " +
			"is shown to see the writes the cut dropped"})
}

func powerCut(c *harness.Ctx) {
	const payload, ios, maxSectors = 128 * MiB, 300, 64
	for rnd, delay := range []time.Duration{20 * time.Second, 45 * time.Second} {
		seed := c.Seed*10 + uint64(rnd)
		id := fmt.Sprintf("l6r%d", rnd)
		ct := c.PatternContainer(id, luks.Default(), payload, seed)
		c.ProtectHeader(ct)
		cd := c.CacheDisk(id, ct.Path, 4096)
		n := c.Attach(id, ct.Path, harness.DiskOpts{Cache: cd})
		vol := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter").Volume
		ack := c.Tool("l6_ack.txt")
		c.PS("Remove-Item "+ack+" -ErrorAction SilentlyContinue", 0)
		b := guesttools.BlkRun{Device: guesttools.VolumeDevice(vol), Seed: seed, Epochs: 100000, IOs: ios, Threads: 8, MaxSectors: maxSectors, AckLog: ack}
		pid := c.Spawn(c.Tool("blktest.exe")+" "+b.Args(), c.Tool("l6_out.txt"))
		time.Sleep(delay)
		c.Expect(c.G.Alive(pid), "blktest stopped before the power cut:\n%s", report.Tail(c.Text(c.Tool("l6_out.txt")), 1500))
		res, err := c.VM.PowerCut([]*nbdcache.Server{cd}, seed, 0.5, 15*time.Minute)
		c.Must(err, "power cut")
		c.Logf("power cut %d: %v", rnd, res)
		c.Expect(res[0].Applied+res[0].Dropped > 0, "power cut %d found no unflushed writes to lose: %v", rnd, res)
		acked := guesttools.LastAck(c.Text(ack))
		c.Expect(acked > 0, "no epoch was acknowledged before the power cut")
		c.Detach(id)
		cd.Stop()
		out := c.Decrypt(ct)
		s := pattern.NewSchedule(seed, payload, 4096, ios, maxSectors, 0)
		problems, err := s.CheckAfterCrash(out, acked, 0)
		c.Must(err, "checking after the power cut")
		c.Expect(len(problems) == 0, "power cut %d: acknowledged data lost or damaged (acked %d): %v", rnd, acked, head(problems, 10))
		if res[0].Dropped > 0 {
			// control: the check must notice the writes the cut dropped from the next epoch
			control, err := s.CheckAfterCrash(out, acked+1, 0)
			c.Must(err, "the control check")
			c.Expect(len(control) > 0, "control failed: claiming one more acknowledged epoch wasn't detected (the check is blind)")
		}
		os.Remove(out)
		c.Logf("power cut %d: %d acknowledged epochs intact", rnd, acked)
	}
}
