// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
)

func init() {
	harness.Register(harness.Test{ID: "L11", Name: "big-disk", Layer: harness.LayerLUKS, Run: bigDisk,
		Title: "disks bigger than 2 TiB: data around byte 4 GiB, around sector 2^32 and at the end of a 3 TiB volume is " +
			"encrypted as cryptsetup does; data the host encrypted far out reads back; IV wrap warning for -plain"})
}

// BigConfigs are the formats the big-disk tests use (shared with the file system layer's).
var BigConfigs = []struct {
	Name       string
	Format     luks.Format
	DiskSector int
}{
	{"l2-xts512-4k", luks.LUKS2("aes-xts-plain64", 512, 4096), 512},
	{"l2-xts256-512", luks.LUKS2("aes-xts-plain64", 256, 512), 512},
	{"l2-essiv-4k-4kn", luks.LUKS2("aes-cbc-essiv:sha256", 256, 4096), 4096},
	{"l2-xtsplain-4k", luks.LUKS2("aes-xts-plain", 512, 4096), 512}, // 32-bit IVs: wrap at 2 TiB, as in dm-crypt
	{"l1-xts512", luks.LUKS1("aes-xts-plain64", 512, "sha256"), 512},
}

const bigPayload = 3 * TiB

func patternAt(seed uint64, off, n int64, gen uint64) []byte {
	return pattern.Uniform(seed, uint64(off/pattern.UnitSize), int(n/pattern.UnitSize), gen)
}

func bigDisk(c *harness.Ctx) {
	const twoTiB = int64(1) << 41 // 2^32 512-byte units
	// the oracle first: on images cryptsetup encrypted, the host's own decryption must give the
	// plaintext (and must not from the wrong place: the check isn't blind)
	for i, cfg := range BigConfigs {
		const size = 8 * MiB
		seed := c.Seed + 2000 + uint64(i)
		ct := c.PatternContainer("l11o_"+strings.ReplaceAll(cfg.Name, "-", "_"), cfg.Format, size, seed)
		for _, r := range [][2]int64{{0, 64 << 10}, {3 * MiB, 128 << 10}, {size - 64<<10, 64 << 10}} {
			got, err := ct.DecryptRegion(r[0], r[1], "", 0)
			c.Must(err, "decrypting")
			c.Expect(bytes.Equal(got, patternAt(seed, r[0], r[1], 0)), "oracle: the host's decryption disagrees with cryptsetup on %s at %d", cfg.Name, r[0])
		}
		got, err := ct.DecryptRegion(0, 64<<10, "", int64(ct.Sector))
		c.Must(err, "decrypting")
		c.Expect(!bytes.Equal(got, patternAt(seed, int64(ct.Sector), 64<<10, 0)), "oracle: blind on %s (wrong IVs still decrypt)", cfg.Name)
		os.Remove(ct.Path)
	}
	c.Logf("oracle: the host's decryption agrees with cryptsetup on every configuration")

	for i, cfg := range BigConfigs {
		seed := c.Seed*100 + 20 + uint64(i)
		ct := c.Container("l11_"+strings.ReplaceAll(cfg.Name, "-", "_"), cfg.Format, bigPayload, "")
		c.ProtectHeader(ct)
		sec := int64(ct.Sector)
		var regions [][2]int64
		for _, r := range [][2]int64{{0, 64 << 10}, {4*GiB - 32<<10, 64 << 10}, {twoTiB - 64<<10, 128 << 10},
			{twoTiB + 5*MiB, 64 << 10}, {bigPayload - MiB, MiB}} {
			regions = append(regions, [2]int64{r[0] - r[0]%sec, r[1]})
		}
		// the read path, independently of the write path: the host puts data far out first
		hostOff, hostLen := int64(2*TiB+512*GiB), int64(256<<10)
		c.Must(ct.EncryptRegion(hostOff, patternAt(seed+1, hostOff, hostLen, 0)), "encrypting far out")
		n := c.Attach("l11", ct.Path, harness.DiskOpts{Sector: cfg.DiskSector})
		o := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter")
		if cfg.Format.PlainIVs() {
			c.Expect(strings.Contains(o.Output, "repeats its IVs every 2 TiB"), "%s: no warning about the IVs that repeat past 2 TiB:\n%s", cfg.Name, o.Output)
		}
		st := c.Status()
		c.Expect(strings.Contains(st, fmt.Sprintf("(%d bytes", int64(bigPayload))), "%s: the volume should be %d bytes:\n%s", cfg.Name, int64(bigPayload), st)
		dev := guesttools.VolumeDevice(o.Volume)
		out := blktest(c, guesttools.Region(dev, seed+1, 0, "check", hostOff, hostLen), 10*time.Minute)
		c.Expect(strings.Contains(out, "BLKTEST_OK"), "%s: data the host encrypted at %d reads back wrong:\n%s", cfg.Name, hostOff, out)
		for _, r := range regions {
			for _, verb := range []string{"write", "check"} {
				out := blktest(c, guesttools.Region(dev, seed, 3, verb, r[0], r[1]), 10*time.Minute)
				c.Expect(strings.Contains(out, "BLKTEST_OK"), "%s: region %d+%d %s failed:\n%s", cfg.Name, r[0], r[1], verb, out)
			}
		}
		out = blktest(c, guesttools.Edge(dev), 10*time.Minute)
		c.Expect(strings.Contains(out, "BLKTEST_OK"), "%s: bounds checks on the 3 TiB volume failed:\n%s", cfg.Name, out)
		c.Close(fmt.Sprint(o.Volume))
		c.Detach("l11")
		got, err := ct.DecryptRegion(hostOff, hostLen, "", 0)
		c.Must(err, "decrypting")
		c.Expect(bytes.Equal(got, patternAt(seed+1, hostOff, hostLen, 0)), "%s: the host's data far out changed", cfg.Name)
		for _, r := range regions {
			want := patternAt(seed, r[0], r[1], 3)
			got, err := ct.DecryptRegion(r[0], r[1], "", 0)
			c.Must(err, "decrypting")
			if !bytes.Equal(got, want) {
				k := int64(0)
				for ; k < r[1] && bytes.Equal(got[k:k+512], want[k:k+512]); k += 512 {
				}
				c.Fatalf("%s: region %d+%d isn't encrypted as cryptsetup would: first bad unit at byte %d (512-byte unit %d)",
					cfg.Name, r[0], r[1], r[0]+k, (r[0]+k)/512)
			}
		}
		c.DoneWith(ct.Path)
	}
}
