// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
)

func init() {
	harness.Register(harness.Test{ID: "L9", Name: "readonly-trim", Layer: harness.LayerLUKS, Run: readonlyTrim,
		Title: "read-only (--readonly and write-protected media) refuses raw writes and leaves the disk unchanged; TRIM is " +
			"refused unless allowed (--allow-discards or the header's persistent flag), and translated to the right ciphertext range"})
}

var trimsRE = regexp.MustCompile(`(\d+) trims`)

func trimCount(st string) int {
	m := trimsRE.FindStringSubmatch(st)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func readonlyTrim(c *harness.Ctx) {
	const payload = 128 * MiB
	seed := c.Seed + 9
	ct := c.PatternContainer("l9", luks.Default(), payload, seed)
	c.ProtectHeader(ct)
	whole, err := image.FileSHA256(ct.Path)
	c.Must(err, "hashing")

	for _, ro := range []struct {
		what string
		opts harness.DiskOpts
		args string
	}{{"--readonly", harness.DiskOpts{}, "--readonly"}, {"write-protected media", harness.DiskOpts{ReadOnly: true}, ""}} {
		n := c.Attach("l9", ct.Path, ro.opts)
		vol := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter "+ro.args).Volume
		c.Expect(strings.Contains(c.Status(), "read-only"), "%s: status doesn't show read-only", ro.what)
		dev := guesttools.VolumeDevice(vol)
		out := blktest(c, guesttools.Region(dev, seed, 5, "write", MiB, 64<<10), 5*time.Minute)
		c.Expect(!strings.Contains(out, "BLKTEST_OK"), "%s: a raw write to the read-only volume succeeded:\n%s", ro.what, out)
		checkPattern(c, ro.what, vol, seed, payload)
		c.Close(fmt.Sprint(vol))
		c.Detach("l9")
		h, err := image.FileSHA256(ct.Path)
		c.Must(err, "hashing")
		c.Expect(h == whole, "%s: the container changed", ro.what)
	}

	// TRIM through blktest (raw DSM requests): refused unless discards are allowed; when they
	// are, the disk (NVMe: Windows doesn't TRIM USB bulk-only disks) deallocates exactly the
	// trimmed ranges, which the host model then treats as undefined
	const epochs, ios, maxSectors, trims = 4, 100, 64, 40
	for i, allow := range []bool{false, true} {
		s := seed + 1 + uint64(i)
		tc := c.PatternContainer(fmt.Sprintf("l9t%d", i), luks.Default(), payload, s)
		c.ProtectHeader(tc)
		n := c.Attach("l9t", tc.Path, harness.DiskOpts{NVMe: true})
		args := "--no-letter"
		if allow {
			args += " --allow-discards"
		}
		vol := c.Open(fmt.Sprintf("disk%d", n), pw, args).Volume
		st := c.Status()
		c.Expect(strings.Contains(st, "discards") == allow, "status: discards should be %v:\n%s", allow, st)
		c.Expect(!strings.Contains(st, "no-TRIM-on-disk"), "the NVMe test disk doesn't offer TRIM:\n%s", st)
		mapFile := c.Tool("l9_map.txt")
		runBlk(c, fmt.Sprintf("TRIM allowed=%v", allow), guesttools.BlkRun{Device: guesttools.VolumeDevice(vol), Seed: s, Epochs: epochs,
			IOs: ios, Threads: 4, MaxSectors: maxSectors, Trims: trims, MapOut: mapFile, Flags: guesttools.DefaultVerify})
		// a TRIM that doesn't waive zeros on later reads is refused: decrypted, trimmed sectors
		// are garbage, whatever the disk below does
		out := c.PS(fmt.Sprintf("& %s trim %s 0 1048576 0", c.Tool("blktest.exe"), guesttools.VolumeDevice(vol)), 0).Stdout
		c.Expect(strings.Contains(out, "TRIM_FAILED"), "a TRIM asking for zeros afterwards wasn't refused: %s", out)
		got := trimCount(c.Status())
		mapText := c.Text(mapFile)
		c.Close(fmt.Sprint(vol))
		c.Detach("l9t")
		c.Logf("TRIM allowed=%v: the volume passed %d TRIM requests down", allow, got)
		if !allow {
			c.Expect(got == 0, "the volume passed %d TRIM requests down although discards weren't allowed", got)
			c.DoneWith(tc.Path)
			continue
		}
		c.Expect(got > 0, "TRIM was allowed but the volume passed none down")
		// the trimmed ranges are zeroes in the image (QEMU deallocates), so they can't decrypt
		// to the model: CheckAfterCrash skips them; everything else must be intact
		img := c.Decrypt(tc)
		sch := pattern.NewSchedule(s, payload, 4096, ios, maxSectors, trims)
		gens, err := pattern.ParseGenMap(mapText)
		c.Must(err, "reading the map")
		problems, err := sch.CheckAfterCrash(img, epochs, 0)
		os.Remove(img)
		c.Must(err, "checking")
		c.Expect(len(problems) == 0, "data next to trimmed ranges damaged: %v", head(problems, 10))
		// each trimmed 4 KiB unit that stayed trimmed must be zeroes in the ciphertext image:
		// the TRIM reached the right place
		var trimmed, zero int
		for u, g := range gens {
			if g != pattern.Trimmed || u%8 != 0 {
				continue
			}
			trimmed++
			b, err := image.ReadAt(tc.Path, tc.DataOffset+int64(u)*pattern.UnitSize, 4096)
			c.Must(err, "reading the image")
			if allZero(b) {
				zero++
			}
		}
		c.Logf("trimmed 4 KiB blocks: %d, deallocated in the image: %d", trimmed, zero)
		c.Expect(trimmed > 0 && zero*2 >= trimmed, "trimmed blocks weren't deallocated on the disk (%d of %d)", zero, trimmed)
		c.DoneWith(tc.Path)
	}

	// the persistent allow-discards flag in the LUKS2 header
	c.RewriteHeader(ct, func(md map[string]any) { luks.Obj(md, "config")["flags"] = []any{"allow-discards"} })
	n := c.Attach("l9", ct.Path, harness.DiskOpts{NVMe: true})
	vol := c.Open(fmt.Sprintf("disk%d", n), pw, "--no-letter").Volume
	st := c.Status()
	c.Expect(strings.Contains(st, "discards"), "the header's persistent allow-discards flag was ignored:\n%s", report.Tail(st, 1000))
	c.Close(fmt.Sprint(vol))
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
