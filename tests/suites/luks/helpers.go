// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package luks holds the tests of the LUKS layer: the decrypted block device itself, used
// raw (no file system on it). Data is written and checked with blktest's deterministic
// pattern and verified on the host by cryptsetup's own decryption.
package luks

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"winvol.test/internal/guesttools"
	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
)

const (
	MiB = 1 << 20
	GiB = 1 << 30
	TiB = 1 << 40
	pw  = harness.Passphrase
)

func blktest(c *harness.Ctx, args string, timeout time.Duration) string {
	r := c.PS(fmt.Sprintf(`& %s %s; "RC=$LASTEXITCODE"`, c.Tool("blktest.exe"), args), timeout)
	out := r.Stdout
	// PowerShell's own errors (blktest not started at all) go to stderr: keep them
	if s := strings.TrimSpace(r.Stderr); s != "" && !strings.Contains(out, "RC=0") {
		out += "\nSTDERR: " + report.Tail(s, 2000)
	}
	return out
}

// runBlk runs a blktest run on a volume and fails unless it ends cleanly.
func runBlk(c *harness.Ctx, what string, b guesttools.BlkRun) string {
	out := blktest(c, b.PSArgs(), time.Hour)
	c.Expect(b.OK(out), "%s: blktest failed:\n%s", what, report.Tail(out, 3000))
	return out
}

// checkPattern checks that a volume reads blktest's generation-0 pattern at a few places:
// the right key decrypts it, and the payload starts where it should.
func checkPattern(c *harness.Ctx, what string, vol int, seed uint64, size int64) {
	dev := guesttools.VolumeDevice(vol)
	for _, r := range [][2]int64{{0, 64 << 10}, {size / 2, 64 << 10}, {size - 64<<10, 64 << 10}} {
		out := blktest(c, guesttools.Region(dev, seed, 0, "check", r[0], r[1]), 10*time.Minute)
		c.Expect(strings.Contains(out, "BLKTEST_OK"), "%s: the volume doesn't read the container's data at %d:\n%s", what, r[0], report.Tail(out, 1500))
	}
}

// hostVerifyBlk decrypts a container with cryptsetup and checks its payload against the
// replayed schedule of a blktest run (and against blktest's own final map, if given).
func hostVerifyBlk(c *harness.Ctx, ct *luks.Container, s *pattern.Schedule, epochs int, mapText string) {
	out := c.Decrypt(ct)
	defer os.Remove(out)
	if mapText != "" {
		gens, err := pattern.ParseGenMap(mapText)
		c.Must(err, "%s: reading blktest's map", ct.Name)
		c.Expect(slices.Equal(gens, s.Replay(epochs)), "%s: blktest's final map differs from the host's replay", ct.Name)
	}
	problems, err := s.CheckAfterCrash(out, epochs, 0)
	c.Must(err, "checking %s", ct.Name)
	c.Expect(len(problems) == 0, "%s: the decrypted payload differs from the model: %v", ct.Name, head(problems, 10))
}

func head[T any](s []T, n int) []T {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// sectorOf is the sector size of a volume on a disk: the larger of the two.
func sectorOf(ct *luks.Container, diskSector int) int { return max(ct.Sector, diskSector) }

// holdRaw starts a process that keeps the raw device open for reading and writing (blktest
// hold) and returns its pid once the handle is open.
func holdRaw(c *harness.Ctx, dev, name string) int {
	out := c.Tool(name + "_hold.txt")
	pid := c.Spawn(fmt.Sprintf("%s hold %s 600", c.Tool("blktest.exe"), dev), out)
	for i := 0; i < 60; i++ {
		text := c.Text(out)
		if strings.Contains(text, "HOLDING") {
			return pid
		}
		if strings.Contains(text, "HOLD_FAILED") || !c.G.Alive(pid) {
			c.Fatalf("couldn't hold %s open: %s", dev, text)
		}
		time.Sleep(time.Second)
	}
	c.Fatalf("holding %s open: no answer", dev)
	return 0
}
