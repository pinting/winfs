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
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/report"
)

func init() {
	harness.Register(harness.Test{ID: "L12", Name: "perf", Layer: harness.LayerLUKS, Run: perf,
		Title: "performance: throughput through WinLUKS (AES-NI, XTS) compared with the same NVMe disk raw; logged, and a " +
			"failure only below a quarter of the raw speed"})
}

var benches = []struct {
	name                 string
	mib, blockKiB, depth int
	random               bool
}{
	{"sequential 1 MiB QD8", 1024, 1024, 8, false},
	{"random 4 KiB QD1", 128, 4, 1, true},
	{"random 4 KiB QD32", 512, 4, 32, true},
}

func bench(c *harness.Ctx, dev string) [][2]int {
	var res [][2]int
	for _, b := range benches {
		out := blktest(c, guesttools.Bench(dev, b.mib, b.blockKiB, b.depth, b.random), 30*time.Minute)
		w, r, ok := guesttools.BenchResult(out)
		c.Expect(ok, "benchmark %s on %s failed:\n%s", b.name, dev, report.Tail(out, 1500))
		res = append(res, [2]int{w, r})
	}
	return res
}

func perf(c *harness.Ctx) {
	rawImg := c.Path("l12_raw.img")
	c.Must(image.Sparse(rawImg, 2*GiB), "making the raw disk")
	n := c.Attach("l12r", rawImg, harness.DiskOpts{NVMe: true})
	raw := bench(c, fmt.Sprintf(`\\.\PhysicalDrive%d`, n))
	c.Detach("l12r")
	os.Remove(rawImg)

	ct := c.Container("l12", luks.Default(), 2*GiB, "")
	c.ProtectHeader(ct)
	n = c.Attach("l12", ct.Path, harness.DiskOpts{NVMe: true})
	vol := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter").Volume
	enc := bench(c, guesttools.VolumeDevice(vol))
	c.Close(fmt.Sprint(vol))
	var slow []string
	for i, b := range benches {
		rw, rr, w, r := raw[i][0], raw[i][1], enc[i][0], enc[i][1]
		c.Logf("%-22s raw: write %5d MB/s, read %5d MB/s | WinLUKS: write %5d MB/s (%d%%), read %5d MB/s (%d%%)",
			b.name, rw, rr, w, 100*w/max(rw, 1), r, 100*r/max(rr, 1))
		if w*4 < rw || r*4 < rr {
			slow = append(slow, b.name)
		}
	}
	c.Expect(len(slow) == 0, "WinLUKS is below a quarter of the raw disk's speed: %s", strings.Join(slow, ", "))
}
