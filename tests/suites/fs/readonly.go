// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
)

func init() {
	harness.Register(harness.Test{ID: "F9", Name: "readonly-trim", Layer: harness.LayerFS, Run: readonlyTrimFS,
		Title: "a file system on a read-only volume (--readonly, write-protected media) mounts, reads right, can't be " +
			"written, and the disk stays unchanged; the file system's own TRIM of freed clusters reaches the disk only " +
			"when discards are allowed (--allow-discards, the header's persistent flag)"})
}

func readonlyTrimFS(c *harness.Ctx) {
	files := image.Files{"ro.txt": []byte("read only\r\n"), "big.bin": pattern.Bytes(c.Seed, 14, 3*MiB)}
	sums := files.Tree()
	v := c.NewVolume(harness.VolumeSpec{ID: "f9", Size: 256 * MiB})
	putFiles(c, v, files)
	v.Unmount()
	v.Unplug()
	whole, err := image.FileSHA256(v.Image)
	c.Must(err, "hashing")
	letter := v.Letter

	for _, ro := range []struct {
		what string
		opts harness.DiskOpts
		args string
	}{{"--readonly", harness.DiskOpts{}, "--readonly"}, {"write-protected media", harness.DiskOpts{ReadOnly: true}, ""}} {
		n := c.Attach("f9", v.Image, ro.opts)
		c.Open(fmt.Sprintf("disk%d", n), pw, "--letter "+letter+" "+ro.args)
		c.Expect(strings.Contains(c.Status(), "read-only"), "%s: status doesn't show read-only", ro.what)
		out := c.PS(fmt.Sprintf(`Set-Content %s:\new.txt 'x' -ErrorAction SilentlyContinue; Test-Path %s:\new.txt`, letter, letter), 0).Stdout
		c.Expect(strings.Contains(out, "False"), "%s: wrote to a read-only volume", ro.what)
		for name, h := range sums {
			c.Expect(c.SHA(letter+`:\`+name) == h, "%s: %s reads wrong", ro.what, name)
		}
		c.Close(letter + ":")
		c.Detach("f9")
		h, err := image.FileSHA256(v.Image)
		c.Must(err, "hashing")
		c.Expect(h == whole, "%s: the container changed", ro.what)
	}

	// TRIM: Windows TRIMs NVMe disks (not USB bulk-only ones); the file system trims the
	// freed clusters itself some seconds after a delete
	trimmer := c.FS.Caps().Trim
	for _, allow := range []bool{false, true} {
		n := c.Attach("f9", v.Image, harness.DiskOpts{NVMe: true})
		args := "--letter " + letter
		if allow {
			args += " --allow-discards"
		}
		c.Open(fmt.Sprintf("disk%d", n), pw, args)
		st := c.Status()
		c.Expect(strings.Contains(st, "discards") == allow, "status: discards should be %v:\n%s", allow, st)
		bs0, err := c.VM.BlockStats("f9")
		c.Must(err, "block stats")
		c.MustPS(fmt.Sprintf(`$b = New-Object byte[] 1048576; (New-Object Random 5).NextBytes($b); $f = [IO.File]::Create('%s:\trimme.bin'); `+
			`for ($i = 0; $i -lt 64; $i++) { $f.Write($b, 0, $b.Length) }; $f.Flush($true); $f.Close()`, letter), 10*time.Minute)
		z0, err := image.ZeroBlocks(v.Image, luks.DataOffset)
		c.Must(err, "counting zero blocks")
		c.MustPS(fmt.Sprintf(`Remove-Item %s:\trimme.bin`, letter), 2*time.Minute)
		trims := 0
		wait := 45 * time.Second
		if allow && trimmer {
			wait = 2 * time.Minute
		}
		for deadline := time.Now().Add(wait); time.Now().Before(deadline); {
			time.Sleep(5 * time.Second)
			trims = trimCount(c.Status())
			if allow && trims > 0 {
				time.Sleep(10 * time.Second) // the file system may send the rest in further requests
				break
			}
		}
		bs1, err := c.VM.BlockStats("f9")
		c.Must(err, "block stats")
		c.ExpectChkdsk(letter)
		c.Expect(c.SHA(letter+`:\big.bin`) == sums["big.bin"], "data damaged by TRIM")
		c.Close(letter + ":")
		c.Detach("f9")
		// (QEMU's NVMe device doesn't count deallocations in unmap_operations: the image shows them)
		z1, err := image.ZeroBlocks(v.Image, luks.DataOffset)
		c.Must(err, "counting zero blocks")
		c.Logf("TRIM allowed=%v: %d TRIM requests passed down, unmaps %d -> %d, zero 4 KiB blocks %d -> %d",
			allow, trims, bs0.UnmapOperations, bs1.UnmapOperations, z0, z1)
		switch {
		case !allow:
			c.Expect(trims == 0, "the volume passed %d TRIM requests down although discards weren't allowed", trims)
			c.Expect(bs1.UnmapOperations == bs0.UnmapOperations && z1 <= z0, "TRIM reached the disk although discards weren't allowed")
		case trimmer:
			c.Expect(trims > 0, "TRIM was allowed but the volume passed none down")
			c.Expect(z1-z0 >= 64*MiB/4096/2, "the deleted file's blocks weren't discarded on the disk (%d -> %d zero blocks)", z0, z1)
		default:
			c.Logf("%s doesn't TRIM on its own: nothing more to check", c.FS.Windows())
		}
	}
	v.HostVerify(sums, "System Volume Information")

	// the persistent allow-discards flag in the LUKS2 header
	c.RewriteHeader(v.Container, func(md map[string]any) { luks.Obj(md, "config")["flags"] = []any{"allow-discards"} })
	n := c.Attach("f9", v.Image, harness.DiskOpts{})
	c.Open(fmt.Sprintf("disk%d", n), pw, "--letter "+letter)
	c.Expect(strings.Contains(c.Status(), "discards"), "the header's persistent allow-discards flag was ignored")
	c.Close(letter + ":")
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
