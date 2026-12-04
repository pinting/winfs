// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/nbdcache"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
)

func init() {
	harness.Register(harness.Test{ID: "F4", Name: "flush", Layer: harness.LayerFS, Run: flushFS, Plain: true,
		Title: "flush propagation through the file system: FlushFileBuffers on a file reaches the disk (a disk with a volatile " +
			"write cache), write-through writes reach it as FUA or with a flush; on WinLUKS nothing is left unflushed after the close"})
	harness.Register(harness.Test{ID: "F5", Name: "power-cut", Layer: harness.LayerFS, Run: powerCutFS, Plain: true, Reboots: true,
		Needs: journaled, NeedsWhat: "metadata journal",
		Title: "power cut with a volatile disk cache under a journal of acknowledged file operations: every acknowledged " +
			"operation survives, chkdsk and the host's checker find the file system clean"})
}

func flushFS(c *harness.Ctx) {
	v := c.NewVolume(harness.VolumeSpec{ID: "f4", Size: 128 * MiB, Cached: true})
	cd := v.Cache
	time.Sleep(3 * time.Second)
	s0 := cd.Stats()
	c.MustPS(fmt.Sprintf("$f = [IO.File]::Open('%s','Create','ReadWrite','None'); $b = New-Object byte[] 1048576; "+
		"$f.Write($b, 0, $b.Length); $f.Flush($true); $f.Close()", v.Path("flushme.bin")), 0)
	s1 := cd.Stats()
	c.Expect(s1.Flushes > s0.Flushes, "FlushFileBuffers on a file didn't reach the disk: %+v -> %+v", s0, s1)
	c.Logf("file flush: flushes %d -> %d, pending atoms %d", s0.Flushes, s1.Flushes, s1.PendingAtoms)

	// write-through (FILE_FLAG_WRITE_THROUGH) must reach the disk as FUA writes or flushes,
	// without FlushFileBuffers
	out := c.MustPS(fmt.Sprintf("$f = New-Object IO.FileStream('%s', [IO.FileMode]::Create, [IO.FileAccess]::ReadWrite, "+
		"[IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough); $b = New-Object byte[] 262144; "+
		"$f.Write($b, 0, $b.Length); $f.Close(); 'WT_OK'", v.Path("wt.bin")), 0)
	c.Expect(strings.Contains(out, "WT_OK"), "write-through write failed: %s", out)
	s2 := cd.Stats()
	c.Logf("write-through: FUA writes %d -> %d, flushes %d -> %d, pending atoms %d", s1.FUAWrites, s2.FUAWrites, s1.Flushes, s2.Flushes, s2.PendingAtoms)
	c.Expect(s2.FUAWrites > s1.FUAWrites || s2.Flushes > s1.Flushes, "a write-through write reached the disk neither as FUA nor with a flush: %+v -> %+v", s1, s2)

	v.Unmount()
	s3 := cd.Stats()
	if v.Encrypted() {
		// closing flushes the disk below: WinLUKS' promise
		c.Expect(s3.PendingAtoms == 0, "writes still unflushed on the disk after the dismount: %+v", s3)
	} else {
		// a plain disk taken offline: whatever Windows leaves in the disk's cache is Windows' doing
		c.Logf("plain disk taken offline: %d write(s) left in the disk's volatile cache", s3.PendingAtoms)
	}
	c.Expect(s3.Flushes > s2.Flushes, "the dismount didn't flush the disk: %+v -> %+v", s2, s3)
	v.Unplug()
	v.HostCheck()
	v.Done()
}

func powerCutFS(c *harness.Ctx) {
	// fsx journal: creates, writes and renames files, logging each operation once it is
	// durable (flushed); it writes ~10 MB/s and deletes little: room for minutes
	v := c.NewVolume(harness.VolumeSpec{ID: "f5", Size: 1 * GiB, Cached: true})
	ack := c.Tool("f5_jack.txt")
	c.PS(fmt.Sprintf(`Remove-Item %s -ErrorAction SilentlyContinue; New-Item -ItemType Directory %s | Out-Null`, ack, v.Path("j")), 0)
	seed := c.Seed + 4242
	pid := c.Spawn(fmt.Sprintf("%s journal %s %s %d 3600", c.Tool("fsx.exe"), v.Path("j"), ack, seed), c.Tool("f5_jout.txt"))
	time.Sleep(40 * time.Second)
	c.Expect(c.G.Alive(pid), "fsx journal stopped before the power cut:\n%s", report.Tail(c.Text(c.Tool("f5_jout.txt")), 1500))
	res, err := c.VM.PowerCut([]*nbdcache.Server{v.Cache}, seed, 0.5, 15*time.Minute)
	c.Must(err, "power cut")
	c.Logf("power cut: %v", res)
	v.Rediscover()
	ackText := c.Text(ack)
	v.Mount()
	got := c.GuestTree(v.Path("j"))
	problems, nacked, err := pattern.JournalCheck(seed, strings.ReplaceAll(strings.ReplaceAll(ackText, "\r\n", "\n"), "\n", "\r\n"), got)
	c.Must(err, "checking the journal")
	c.Expect(nacked > 0, "no journal operation was acknowledged")
	c.Expect(len(problems) == 0, "%s lost acknowledged operations (%d acknowledged): %v", c.FS.Windows(), nacked, problems[:min(10, len(problems))])
	c.ExpectChkdsk(v.Letter)
	v.Unmount()
	v.Unplug()
	v.Cache.Stop()
	v.HostCheck()
	c.Logf("power cut: %d acknowledged operations intact", nacked)
	v.Done()
}
