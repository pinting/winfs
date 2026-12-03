// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
)

func init() {
	harness.Register(harness.Test{ID: "L3", Name: "raw-oracle", Layer: harness.LayerLUKS, Run: rawOracle,
		Title: "raw block oracle: blktest on every cipher, sector size and layout (whole disk, GPT, MBR, 4Kn); edges, odd " +
			"buffers, big transfers; decrypted by cryptsetup and compared with the model"})
}

type oracleConfig struct {
	name       string
	format     luks.Format
	diskSector int
	layout     string // whole, gpt, mbr
	maxSectors int
	threads    int
}

var oracleConfigs = []oracleConfig{
	{"l2-xts512-4k", luks.LUKS2("aes-xts-plain64", 512, 4096), 512, "whole", 512, 8},
	{"l2-xts256-512", luks.LUKS2("aes-xts-plain64", 256, 512), 512, "whole", 4096, 16},
	// AES-192: CBC (OpenSSL, which cryptsetup uses without AF_ALG, has no XTS-AES-192; the host vectors cover it)
	{"l2-essiv192-4k-4kn", luks.LUKS2("aes-cbc-essiv:sha256", 192, 4096), 4096, "whole", 256, 8},
	{"l2-xts512-512-on-4kn", luks.LUKS2("aes-xts-plain64", 512, 512), 4096, "whole", 256, 8},
	{"l2-essiv-4k-gpt", luks.LUKS2("aes-cbc-essiv:sha256", 256, 4096), 512, "gpt", 128, 8},
	{"l2-xtsplain-4k", luks.LUKS2("aes-xts-plain", 512, 4096), 512, "whole", 128, 8},
	{"l2-cbcplain64-2k", luks.LUKS2("aes-cbc-plain64", 128, 2048), 512, "whole", 128, 8},
	{"l1-xts512-mbr", luks.LUKS1("aes-xts-plain64", 512, "sha512"), 512, "mbr", 1024, 8},
	{"l1-essiv", luks.LUKS1("aes-cbc-essiv:sha256", 256, "sha256"), 512, "whole", 128, 8},
	{"l1-cbcplain", luks.LUKS1("aes-cbc-plain", 256, "sha1"), 512, "whole", 64, 4},
	{"l1-xtsplain-256", luks.LUKS1("aes-xts-plain", 256, "sha256"), 512, "whole", 64, 4},
}

func rawOracle(c *harness.Ctx) {
	const payload, epochs, ios = 64 * MiB, 10, 200
	for i, cfg := range oracleConfigs {
		c.Logf("L3 %s", cfg.name)
		seed := c.Seed*100 + uint64(i)
		ct := c.PatternContainer("l3_"+strings.ReplaceAll(cfg.name, "-", "_"), cfg.format, payload, seed)
		img, base := ct.Path, int64(0)
		var err error
		switch cfg.layout {
		case "gpt":
			img = c.Path("l3_disk.img")
			var offs []int64
			offs, err = image.GPTDisk(img, []image.Part{{Source: ct.Path, Size: ct.TotalSize(), GPT: "8300"}}, ct.TotalSize()+4*MiB)
			if err == nil {
				base = offs[0]
			}
		case "mbr":
			img = c.Path("l3_disk.img")
			var offs []int64
			offs, err = image.MBRDisk(img, []image.Part{{Source: ct.Path, Size: ct.TotalSize(), MBR: 0x83}}, ct.TotalSize()+2*MiB, 512)
			if err == nil {
				base = offs[0]
			}
		}
		c.Must(err, "making the %s disk", cfg.layout)
		c.Protect(cfg.name, img, base, luks.DataOffset)
		id := fmt.Sprintf("l3%d", i)
		n := c.Attach(id, img, harness.DiskOpts{Sector: cfg.diskSector})
		dev := fmt.Sprintf("disk%d", n)
		if cfg.layout != "whole" {
			dev += "p1"
		}
		vol := c.Open(dev, pw, "--no-letter").Volume
		sector := sectorOf(ct, cfg.diskSector)
		st := c.Status()
		c.Expect(strings.Contains(st, fmt.Sprintf("%d-byte sectors", sector)), "%s: the volume should have %d-byte sectors:\n%s", cfg.name, sector, st)
		mapFile := c.Tool("l3_map.txt")
		runBlk(c, cfg.name, guesttools.BlkRun{Device: guesttools.VolumeDevice(vol), Seed: seed, Epochs: epochs, IOs: ios,
			Threads: cfg.threads, MaxSectors: cfg.maxSectors, MapOut: mapFile, Flags: guesttools.DefaultVerify})
		eout := blktest(c, guesttools.Edge(guesttools.VolumeDevice(vol)), 10*time.Minute)
		c.Expect(strings.Contains(eout, "BLKTEST_OK"), "%s: bounds/alignment checks failed:\n%s", cfg.name, eout)
		odd := map[string]bool{}
		for _, m := range regexp.MustCompile(`off alignment: (exact|refused)`).FindAllStringSubmatch(eout, -1) {
			odd[m[1]] = true
		}
		var kinds []string
		for k := range odd {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		big := len(regexp.MustCompile(`MiB transfer at \d+ \(not aligned to it\): exact`).FindAllString(eout, -1))
		c.Logf("%s: edges fine; odd-address buffers %s, %d big transfer(s) exact", cfg.name, strings.Join(kinds, "/"), big)
		mapText := c.Text(mapFile)
		c.Close(fmt.Sprint(vol))
		c.Detach(id)
		if base != 0 {
			c.Must(image.CopyRegion(img, base, ct.Path, 0, ct.TotalSize(), false), "copying the container out")
		}
		// edge wrote and restored the last sector: the content is unchanged
		hostVerifyBlk(c, ct, pattern.NewSchedule(seed, payload, sector, ios, cfg.maxSectors, 0), epochs, mapText)
		c.DoneWith(img)
		if img != ct.Path {
			_ = os.Remove(ct.Path)
		}
	}
}
