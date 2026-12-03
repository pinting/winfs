// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"strings"
	"time"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
)

func init() {
	harness.Register(harness.Test{ID: "L4", Name: "parallel", Layer: harness.LayerLUKS, Run: parallel,
		Title: "parallel stress: four raw volumes (LUKS1/LUKS2, XTS/ESSIV, 512/4096-byte sectors) written at once from many threads, " +
			"with a memory hog; every volume checked against its model in the guest and on the host"})
}

func parallel(c *harness.Ctx) {
	const payload, epochs, ios, maxSectors = 96 * MiB, 15, 250, 256
	cfgs := []struct {
		id         string
		f          luks.Format
		diskSector int
	}{
		{"a", luks.Default(), 512},
		{"b", luks.LUKS1("aes-cbc-essiv:sha256", 256, "sha256"), 512},
		{"c", luks.LUKS2("aes-xts-plain", 256, 4096), 4096},
		{"d", luks.LUKS2("aes-xts-plain64", 512, 512), 512},
	}
	type vol struct {
		id     string
		ct     *luks.Container
		seed   uint64
		num    int
		sector int
	}
	var vols []vol
	for i, cf := range cfgs {
		seed := c.Seed*1000 + uint64(i)
		ct := c.PatternContainer("l4_"+cf.id, cf.f, payload, seed)
		c.ProtectHeader(ct)
		n := c.Attach("l4"+cf.id, ct.Path, harness.DiskOpts{Sector: cf.diskSector})
		o := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter")
		vols = append(vols, vol{cf.id, ct, seed, o.Volume, sectorOf(ct, cf.diskSector)})
	}
	var pids []int
	for _, v := range vols {
		b := guesttools.BlkRun{Device: guesttools.VolumeDevice(v.num), Seed: v.seed, Epochs: epochs, IOs: ios, Threads: 8,
			MaxSectors: maxSectors, MapOut: c.Tool("l4_map_" + v.id + ".txt"), Flags: []string{"--verify-end"}}
		pids = append(pids, c.Spawn(c.Tool("blktest.exe")+" "+b.Args(), c.Tool("l4_out_"+v.id+".txt")))
	}
	hog := c.Spawn(c.Tool("fsx.exe")+" hog 3000 900", c.Tool("l4_out_hog.txt"))
	c.WaitPIDs(pids, time.Hour)
	c.G.Kill(hog)
	maps := map[string]string{}
	for _, v := range vols {
		out := c.Text(c.Tool("l4_out_" + v.id + ".txt"))
		c.Expect(strings.Contains(out, "BLKTEST_OK") && strings.Contains(out, "VERIFY end: ok"), "l4 %s: blktest failed:\n%s", v.id, report.Tail(out, 2000))
		maps[v.id] = c.Text(c.Tool("l4_map_" + v.id + ".txt"))
	}
	c.Close("--all")
	c.ExpectNoneOpen("volumes left open")
	c.DetachAll()
	for _, v := range vols {
		hostVerifyBlk(c, v.ct, pattern.NewSchedule(v.seed, payload, v.sector, ios, maxSectors, 0), epochs, maps[v.id])
	}
}
