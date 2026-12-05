// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

// The ext4-specific tests (WinExt4; §5 of ext4/GOAL.md). They make their own plain disks:
// file systems made on the host by mkfs.ext4 over ext4img's source trees and profiles,
// read from Windows with e4diag walk (every file opened and read through the Windows
// APIs) and compared with what the core reads from the same image on the host (e4walk).

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"winvol.test/internal/ext4img"
	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
	"winvol.test/internal/vm"
)

func init() {
	for _, t := range []harness.Test{
		{ID: "E1", Name: "ext4-automount", Run: ext4Automount,
			Title: "automount: MBR 0x83, GPT Linux, logical partitions, partitionless fixed and removable disks, several " +
				"ext4 partitions on one disk, ext4 in a basic-data partition each get a drive letter by themselves; " +
				"the letter persists across replug; non-ext4 hidden volumes are left alone"},
		{ID: "E2", Name: "ext4-features", Run: ext4Features,
			Title: "feature matrix: every image of the host matrix (block sizes, inode sizes, ext2/ext3, 32-bit, meta_bg, " +
				"bigalloc, inline data, htree, casefold, quota, MMP, EA inodes, dirty journal, timestamps, devices) reads " +
				"from Windows exactly as the core reads it on the host, and the disk is not written"},
		{ID: "E3", Name: "ext4-names", Run: ext4Names,
			Title: "names: UTF-8 (CJK, emoji, combining), invalid UTF-8 bytes, Windows-forbidden characters, 255-byte names, " +
				"a/A siblings, reserved device names, trailing dots and spaces open and list from Windows and map back " +
				"to the same bytes"},
		{ID: "E6", Name: "ext4-links", Run: ext4Links,
			Title: "links and special files: symlinks made by Linux are reparse points Windows follows (relative) or " +
				"reports (absolute), hard links share an ID, FIFOs and devices are visible but not openable for data"},
		{ID: "E14", Name: "ext4-readonly", Run: ext4ReadOnly,
			Title: "read-only mounts refuse every change (create, write, delete, rename, attributes, EAs, labels) with " +
				"write-protect errors, and the disk is not written"},
		{ID: "E15", Name: "ext4-removal", Run: ext4Removal,
			Title: "removal: safe removal works with nothing open and is vetoed while files are open; surprise removal " +
				"with open files and directory watches leaves nothing behind; the volume comes back at its letter"},
		{ID: "E11", Name: "ext4-corrupt", Run: ext4Corrupt,
			Title: "corruption: randomly damaged images (inodes, extent, directory, xattr blocks, group descriptors, " +
				"journal) mount or are refused, and walking them gives errors for damaged files only: no bugcheck, " +
				"nothing written"},
	} {
		t.Layer = harness.LayerFS
		t.Plain = true
		t.FSOnly = "ext4"
		harness.Register(t)
	}
}

// ---- host side ----

// e4walker builds the core for the host once per run.
func e4walker(c *harness.Ctx) string {
	return c.Cache("e4walk", func() any {
		out := c.Path("e4walk")
		c.Must(ext4img.BuildWalker(c.Root, out, false), "building e4walk")
		return out
	}).(string)
}

// e4source makes one of ext4img's source trees once per run.
func e4source(c *harness.Ctx, o ext4img.Opts, key string) string {
	return c.Cache("e4src-"+key, func() any {
		dir := c.Path("e4src-" + key)
		os.RemoveAll(dir)
		c.Must(ext4img.MakeSource(dir, o), "making the ext4 source tree %s", key)
		return dir
	}).(string)
}

// hostManifest is what the core reads from a file system image on the host.
func hostManifest(c *harness.Ctx, img string, sector int) ext4img.Tree {
	args := []string{img, "walk"}
	if sector > 512 {
		args = []string{"-s", strconv.Itoa(sector), img, "walk"}
	}
	out, err := exec.Command(e4walker(c), args...).Output()
	if err != nil {
		msg := ""
		if ee, ok := err.(*exec.ExitError); ok {
			msg = string(ee.Stderr)
		}
		c.Fatalf("e4walk %s: %v\n%s", img, err, report.Tail(msg, 2000))
	}
	t, err := ext4img.Parse(string(out))
	c.Must(err, "parsing e4walk's manifest")
	return t
}

// compareManifests compares what Windows read with what the core reads on the host.
// Windows sees directories with size 0 and one link, timestamps in 100 ns units, and
// lost+found (the host walk leaves it out).
func compareManifests(want, got ext4img.Tree) []string {
	var p []string
	ticks := func(sec, nsec int64) int64 { return sec*10000000 + nsec/100 }
	for path, w := range want {
		g, ok := got[path]
		if !ok {
			p = append(p, "missing: "+path)
			continue
		}
		var d []string
		if g.Typ != w.Typ {
			d = append(d, fmt.Sprintf("type %c, not %c", g.Typ, w.Typ))
		}
		if g.Perm != w.Perm || g.UID != w.UID || g.GID != w.GID {
			d = append(d, fmt.Sprintf("mode/owner %04o %d:%d, not %04o %d:%d", g.Perm, g.UID, g.GID, w.Perm, w.UID, w.GID))
		}
		if g.Ino != w.Ino {
			d = append(d, fmt.Sprintf("file ID %d, not %d", g.Ino, w.Ino))
		}
		if w.Typ != 'd' {
			if g.Size != w.Size {
				d = append(d, fmt.Sprintf("size %d, not %d", g.Size, w.Size))
			}
			if g.Links != w.Links {
				d = append(d, fmt.Sprintf("%d links, not %d", g.Links, w.Links))
			}
		}
		if g.Content != w.Content {
			d = append(d, fmt.Sprintf("content %s, not %s", report.Head(g.Content, 80), report.Head(w.Content, 80)))
		}
		if g.Xattrs != w.Xattrs {
			d = append(d, fmt.Sprintf("EAs %s, not %s", report.Head(g.Xattrs, 200), report.Head(w.Xattrs, 200)))
		}
		// before 1601 Windows can't say; the driver clamps
		if wt := ticks(w.Mtime, w.Nsec); wt >= -116444736000000000 && ticks(g.Mtime, g.Nsec) != wt {
			d = append(d, fmt.Sprintf("mtime %d.%09d, not %d.%09d", g.Mtime, g.Nsec, w.Mtime, w.Nsec))
		}
		if len(d) > 0 {
			p = append(p, path+": "+strings.Join(d, ", "))
		}
	}
	for path := range got {
		if _, ok := want[path]; !ok && path != "lost+found" && !strings.HasPrefix(path, "lost+found/") {
			p = append(p, "extra: "+path)
		}
	}
	sort.Strings(p)
	return p
}

func expectManifest(c *harness.Ctx, what string, want, got ext4img.Tree) {
	p := compareManifests(want, got)
	c.Expect(len(p) == 0, "%s: Windows reads %d differences from the host's core:\n%s", what, len(p),
		report.Head(strings.Join(p, "\n"), 4000))
}

// e4part is a file system image to put on a test disk.
type e4part struct {
	name string
	img  string
	size int64
}

// e4image makes an image of a profile from its source tree.
func e4image(c *harness.Ctx, p ext4img.Profile) e4part {
	src := e4source(c, p.O, p.SourceKey())
	img := c.Path("e4_" + p.Name + ".img")
	c.Must(ext4img.Build(p, src, img), "making the %s image", p.Name)
	return e4part{name: p.Name, img: img, size: int64(p.SizeMB) << 20}
}

// mkfsDir makes an ext4 image of size MiB from a directory (extra: mkfs.ext4 options).
func mkfsDir(c *harness.Ctx, name, dir string, sizeMB int, extra ...string) e4part {
	img := c.Path("e4_" + name + ".img")
	os.Remove(img)
	c.Must(image.Sparse(img, int64(sizeMB)<<20), "making %s", img)
	args := append([]string{"mkfs.ext4", "-F", "-q", "-L", name}, extra...)
	if dir != "" {
		args = append(args, "-d", dir)
	}
	out, err := exec.Command(args[0], append(args[1:], img)...).CombinedOutput()
	c.Must(err, "mkfs.ext4 %s: %s", name, out)
	return e4part{name: name, img: img, size: int64(sizeMB) << 20}
}

func diskSize(parts []e4part) int64 {
	n := 4 * image.MiB
	for _, p := range parts {
		n += (p.size+image.MiB-1)/image.MiB*image.MiB + image.MiB
	}
	return n
}

// gptDisk puts images into Linux file system partitions (8300) of a new GPT disk.
func gptDisk(c *harness.Ctx, name string, parts []e4part, typ string) string {
	disk := c.Path(name + ".disk")
	var ps []image.Part
	for _, p := range parts {
		ps = append(ps, image.Part{Source: p.img, Size: p.size, GPT: typ})
	}
	_, err := image.GPTDisk(disk, ps, diskSize(parts))
	c.Must(err, "making %s", disk)
	return disk
}

// ---- guest side ----

// ext4VolumesOn waits until WinExt4 has mounted n volumes on disk and returns them by
// partition number.
func ext4VolumesOn(c *harness.Ctx, disk, n int, what string) map[int]harness.Ext4Volume {
	var got map[int]harness.Ext4Volume
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(2 * time.Second) {
		got = map[int]harness.Ext4Volume{}
		for _, v := range c.Ext4Volumes() {
			if v.Disk == disk {
				got[v.Part] = v
			}
		}
		ready := len(got) >= n
		for _, v := range got {
			ready = ready && v.Letter() != ""
		}
		if ready || time.Now().After(deadline) {
			break
		}
	}
	c.Expect(len(got) == n, "%s: WinExt4 mounted %d volumes on disk %d, want %d: %v\n%s", what, len(got), disk, n, got,
		report.Tail(c.Ext4Log(), 3000))
	for part, v := range got {
		c.Expect(v.Letter() != "", "%s: partition %d (%s) got no drive letter", what, part, v.GUID)
	}
	return got
}

// sameImage fails if the disk image changed since its hash h was taken.
func sameImage(c *harness.Ctx, img, h, what string) {
	now, err := image.FileSHA256(img)
	c.Must(err, "hashing %s", img)
	c.Expect(now == h, "%s: the read-only driver wrote to the disk", what)
}

// ext4In finds the ext4 file systems of a disk image (superblocks on MiB boundaries) and
// copies each out; the copies are removed with the test's directory.
func ext4In(c *harness.Ctx, disk string) []string {
	f, err := os.Open(disk)
	c.Must(err, "opening %s", disk)
	defer f.Close()
	st, err := f.Stat()
	c.Must(err, "stat %s", disk)
	var out []string
	sb := make([]byte, 1024)
	for off := int64(0); off+2048 <= st.Size(); off += image.MiB {
		if _, err := f.ReadAt(sb, off+1024); err != nil {
			break
		}
		if sb[56] != 0x53 || sb[57] != 0xef {
			continue
		}
		bs := int64(1024) << binary.LittleEndian.Uint32(sb[24:])
		blocks := int64(binary.LittleEndian.Uint32(sb[4:]))
		if binary.LittleEndian.Uint32(sb[96:])&0x80 != 0 { // 64bit
			blocks |= int64(binary.LittleEndian.Uint32(sb[0x150:])) << 32
		}
		size := blocks * bs
		if bs > 65536 || size <= 0 || off+size > st.Size() {
			continue
		}
		img := c.Path(fmt.Sprintf("%s_fs%d.img", filepath.Base(disk), len(out)))
		os.Remove(img)
		c.Must(image.CopyRegion(disk, off, img, 0, size, true), "copying the file system at %d", off)
		out = append(out, img)
		off += (size+image.MiB-1)/image.MiB*image.MiB - image.MiB
	}
	return out
}

// cleanFS checks every ext4 file system of a disk image with e2fsck -fn: consistent, and
// (clean) left cleanly unmounted
func cleanFS(c *harness.Ctx, disk, what string, clean bool) {
	imgs := ext4In(c, disk)
	c.Expect(len(imgs) > 0, "%s: no ext4 file system on the disk", what)
	for i, img := range imgs {
		out, err := exec.Command("e2fsck", "-fn", img).CombinedOutput()
		c.Expect(err == nil, "%s: file system %d: e2fsck: %v\n%s", what, i, err, report.Tail(string(out), 3000))
		if clean {
			d, _ := exec.Command("dumpe2fs", "-h", img).CombinedOutput()
			c.Expect(regexp.MustCompile(`Filesystem state:\s+clean`).Match(d) &&
				!strings.Contains(string(d), "needs_recovery"), "%s: file system %d wasn't left clean:\n%s", what, i,
				report.Head(string(d), 2000))
		}
		os.Remove(img)
	}
}

// ejectClean removes a test disk safely (the volumes are dismounted cleanly) and unplugs it
func ejectClean(c *harness.Ctx, id string) {
	out := ejector(c, id)
	c.Expect(strings.Contains(out, "EJECT_OK"), "safe removal of %s failed:\n%s", id, out)
	c.Detach(id)
	c.G.WaitDiskGone(vm.SerialOf(id), time.Minute)
}

func imageHash(c *harness.Ctx, img string) string {
	h, err := image.FileSHA256(img)
	c.Must(err, "hashing %s", img)
	return h
}

// ---- E1 ----

func ext4Automount(c *harness.Ctx) {
	small := ext4img.Opts{SmallFiles: 20, NoXattr: true}
	src := e4source(c, small, "small")
	a := mkfsDir(c, "e1a", src, 64)
	b := mkfsDir(c, "e1b", src, 48, "-b", "1024")
	want := hostManifest(c, a.img, 512)
	wantB := hostManifest(c, b.img, 512)
	check := func(letter string, w ext4img.Tree, what string) {
		expectManifest(c, what, w, c.Ext4Walk(letter+`:\`))
	}
	other := c.Path("e1_other.img") // a hidden volume that isn't ext4
	c.Must(os.WriteFile(other, pattern.Bytes(c.Seed, 61, 8<<20), 0o644), "writing %s", other)
	otherPart := e4part{name: "other", img: other, size: 8 << 20}

	type layout struct {
		what  string
		make  func(disk string) error
		opts  harness.DiskOpts
		parts map[int]ext4img.Tree // partition number -> expected tree
	}
	layouts := []layout{
		{what: "MBR 0x83", make: func(d string) error {
			_, err := image.MBRDisk(d, []image.Part{{Source: a.img, Size: a.size, MBR: 0x83}}, diskSize([]e4part{a}), 512)
			return err
		}, parts: map[int]ext4img.Tree{1: want}},
		{what: "GPT Linux, two ext4 partitions and one that isn't ext4", make: func(d string) error {
			_, err := image.GPTDisk(d, []image.Part{{Source: a.img, Size: a.size, GPT: "8300"}, {Source: other, Size: otherPart.size, GPT: "8300"},
				{Source: b.img, Size: b.size, GPT: "8300"}}, diskSize([]e4part{a, b, otherPart}))
			return err
		}, parts: map[int]ext4img.Tree{1: want, 3: wantB}},
		{what: "logical partitions", make: func(d string) error {
			_, err := image.MBRLogicalDisk(d, []image.Part{{Source: b.img, Size: b.size, MBR: 0x83}, {Source: other, Size: otherPart.size, MBR: 0x83},
				{Source: a.img, Size: a.size, MBR: 0x83}}, diskSize([]e4part{a, b, otherPart})+4*image.MiB, 512)
			return err
		}, parts: map[int]ext4img.Tree{1: wantB, 3: want}},
		{what: "ext4 in a basic-data partition (MBR 0x07)", make: func(d string) error {
			_, err := image.MBRDisk(d, []image.Part{{Source: a.img, Size: a.size, MBR: 0x07}}, diskSize([]e4part{a}), 512)
			return err
		}, parts: map[int]ext4img.Tree{1: want}},
		{what: "partitionless fixed disk", make: func(d string) error {
			return image.CopyRegion(a.img, 0, d, 0, a.size, true)
		}, parts: map[int]ext4img.Tree{0: want}},
		{what: "partitionless removable disk", make: func(d string) error {
			return image.CopyRegion(a.img, 0, d, 0, a.size, true)
		}, opts: harness.DiskOpts{Removable: true}, parts: map[int]ext4img.Tree{1: want}}, // Windows' superfloppy volume
		{what: "4096-byte sectors, MBR 0x83", make: func(d string) error {
			_, err := image.MBRDisk(d, []image.Part{{Source: a.img, Size: a.size, MBR: 0x83}}, diskSize([]e4part{a}), 4096)
			return err
		}, opts: harness.DiskOpts{Sector: 4096}, parts: map[int]ext4img.Tree{1: want}},
	}
	for i, l := range layouts {
		id := fmt.Sprintf("e1%c", 'a'+i)
		disk := c.Path(id + ".disk")
		os.Remove(disk)
		c.Must(l.make(disk), "%s: making the disk", l.what)
		n := c.Attach(id, disk, l.opts)
		vols := ext4VolumesOn(c, n, len(l.parts), l.what)
		letters := map[int]string{}
		for part, w := range l.parts {
			v, ok := vols[part]
			c.Expect(ok, "%s: nothing mounted on partition %d (got %v)", l.what, part, vols)
			letters[part] = v.Letter()
			check(v.Letter(), w, fmt.Sprintf("%s, partition %d", l.what, part))
		}
		if i == 0 || i == 1 {
			// the mount manager remembers the letters (unique ID: the file system's UUID)
			c.Detach(id)
			c.G.WaitDiskGone(vm.SerialOf(id), time.Minute)
			n = c.Attach(id, disk, l.opts)
			again := ext4VolumesOn(c, n, len(l.parts), l.what+" after replug")
			for part, letter := range letters {
				c.Expect(again[part].Letter() == letter, "%s: partition %d came back at %s:, not %s:", l.what, part,
					again[part].Letter(), letter)
			}
		}
		// mounted writable: nothing should change what's there, and it must stay consistent
		for part, w := range l.parts {
			check(letters[part], w, fmt.Sprintf("%s, partition %d, at the end", l.what, part))
		}
		ejectClean(c, id)
		cleanFS(c, disk, l.what, true)
		os.Remove(disk)
	}
}

func regexpFind(re, s string) []string { return regexp.MustCompile(re).FindStringSubmatch(s) }

// ---- E2 ----

func ext4Features(c *harness.Ctx) {
	var groups [][]e4part
	var special []struct {
		p    e4part
		prof ext4img.Profile
	}
	var cur []e4part
	wants := map[string]ext4img.Tree{}
	for _, p := range ext4img.Profiles() {
		part := e4image(c, p)
		if p.Name == "journal-replay" {
			c.Must(ext4img.DirtyJournal(part.img), "dirtying the journal")
		}
		wants[p.Name] = hostManifest(c, part.img, max(p.Sector, 512))
		if p.Name == "journal-replay" {
			c.Expect(wants[p.Name]["a.txt"].Content == ext4img.CrcOf([]byte("JJJJJJ")), "the host core didn't replay the journal")
		}
		if p.Sector > 512 {
			special = append(special, struct {
				p    e4part
				prof ext4img.Profile
			}{part, p})
			continue
		}
		cur = append(cur, part)
		if len(cur) == 6 {
			groups = append(groups, cur)
			cur = nil
		}
	}
	if len(cur) > 0 {
		groups = append(groups, cur)
	}
	for gi, g := range groups {
		id := fmt.Sprintf("e2%c", 'a'+gi)
		disk := gptDisk(c, id, g, "8300")
		for _, p := range g {
			os.Remove(p.img)
		}
		h := imageHash(c, disk)
		n := c.Attach(id, disk, harness.DiskOpts{ReadOnly: true})
		vols := ext4VolumesOn(c, n, len(g), "group "+id)
		for i, p := range g {
			v := vols[i+1]
			expectManifest(c, p.name, wants[p.name], c.Ext4Walk(v.Letter()+`:\`))
		}
		c.Detach(id)
		sameImage(c, disk, h, "group "+id)
		var names []string
		for _, p := range g {
			names = append(names, p.name)
		}
		writeAndCheck(c, id, disk, harness.DiskOpts{}, names)
		os.Remove(disk)
	}
	for i, s := range special {
		id := fmt.Sprintf("e2s%d", i)
		disk := c.Path(id + ".disk")
		_, err := image.MBRDisk(disk, []image.Part{{Source: s.p.img, Size: s.p.size, MBR: 0x83}}, diskSize([]e4part{s.p}), s.prof.Sector)
		c.Must(err, "making %s", disk)
		h := imageHash(c, disk)
		n := c.Attach(id, disk, harness.DiskOpts{Sector: s.prof.Sector, ReadOnly: true})
		v := ext4VolumesOn(c, n, 1, s.p.name)[1]
		expectManifest(c, s.p.name, wants[s.p.name], c.Ext4Walk(v.Letter()+`:\`))
		c.Detach(id)
		sameImage(c, disk, h, s.p.name)
		writeAndCheck(c, id, disk, harness.DiskOpts{Sector: s.prof.Sector}, []string{s.p.name})
		os.Remove(disk)
		os.Remove(s.p.img)
	}
}

// ext4Changes is what Windows does to each volume of the feature matrix: new files of
// the awkward sizes, appending, renaming (case only, across directories), deep and wide
// directories (a few hundred names: htree conversions), hard links and symlinks, sizes
// changed both ways, deleting files and a subtree, and renaming and deleting what Linux
// made. Errors are counted, not fatal: read-only volumes refuse all of it.
const ext4Changes = `
$ErrorActionPreference = 'Continue'; $errs = 0
function T([scriptblock]$b) { try { & $b } catch { $script:errs++; "ERR " + $_.Exception.Message } }
$v = '%[1]s:'; $r = $v + 'win'
T { New-Item -ItemType Directory "$r\d1\d2\d3" -Force -ErrorAction Stop | Out-Null }
$rng = New-Object Random 2026
foreach ($n in 0, 1, 4095, 4096, 65537, 300001) { T { $b = New-Object byte[] $n; $rng.NextBytes($b); [IO.File]::WriteAllBytes("$r\f$n.bin", $b) } }
T { [IO.File]::AppendAllText("$r\f1.bin", 'appended') }
T { [IO.File]::WriteAllText("$r\a.txt", 'hello') }
T { Rename-Item "$r\a.txt" 'A.TXT' -ErrorAction Stop }
T { Move-Item "$r\A.TXT" "$r\d1\d2\d3\moved.txt" -ErrorAction Stop }
T { cmd /c mklink /H "$r\hard.bin" "$r\f4096.bin" | Out-Null; if ($LASTEXITCODE) { throw 'mklink /H' } }
T { cmd /c mklink "$r\sym.txt" "d1\d2\d3\moved.txt" | Out-Null; if ($LASTEXITCODE) { throw 'mklink' } }
T { $f = [IO.File]::Open("$r\f65537.bin", 'Open', 'ReadWrite'); $f.SetLength(10000); $f.SetLength(200000); $f.Close() }
T { 1..300 | ForEach-Object { [IO.File]::WriteAllText("$r\d1\many_$_.txt", "$_") } }
T { 1..300 | ? { $_ %% 3 -eq 0 } | ForEach-Object { Remove-Item "$r\d1\many_$_.txt" -ErrorAction Stop } }
T { New-Item -ItemType Directory "$r\gone\x\y" -Force -ErrorAction Stop | Out-Null; 1..20 | ForEach-Object { [IO.File]::WriteAllText("$r\gone\x\y\$_", 'z') }; Remove-Item -Recurse "$r\gone" -ErrorAction Stop }
T { Get-ChildItem $v -File -Force | Select-Object -First 1 | Remove-Item -Force -ErrorAction Stop }
T { Get-ChildItem $v -Directory -Force | ? { $_.Name -ne 'lost+found' -and $_.Name -ne 'win' } | Select-Object -First 1 | Rename-Item -NewName 'renamed by windows' -ErrorAction Stop }
"ERRORS=$errs"
`

// writeAndCheck attaches a disk of feature-matrix volumes writable, changes each from
// Windows, and after a clean removal wants every file system e2fsck clean and read by the
// host core exactly as Windows saw it last.
func writeAndCheck(c *harness.Ctx, id, disk string, opts harness.DiskOpts, names []string) {
	n := c.Attach(id, disk, opts)
	vols := ext4VolumesOn(c, n, len(names), "writing "+id)
	seen := make([]ext4img.Tree, len(names))
	for i, name := range names {
		v, ok := vols[i+1]
		c.Expect(ok, "%s: not mounted for writing", name)
		out := c.PS(fmt.Sprintf(ext4Changes, v.Letter()), 30*time.Minute).Stdout
		ro := c.PS(fmt.Sprintf(`(fsutil fsinfo volumeinfo %s: | Out-String) -match 'Is ReadOnly'`, v.Letter()), time.Minute).Stdout
		if strings.Contains(ro, "True") {
			c.Logf("%s: mounted read-only, the changes were refused", name)
		} else {
			c.Expect(strings.Contains(out, "ERRORS=0"), "%s: changing it from Windows failed:\n%s", name, report.Tail(out, 3000))
		}
		seen[i] = c.Ext4Walk(v.Letter() + `:\`)
	}
	ejectClean(c, id)
	imgs := ext4In(c, disk)
	c.Expect(len(imgs) == len(names), "%s: %d file systems on the disk, not %d", id, len(imgs), len(names))
	for i, img := range imgs {
		if i >= len(names) || seen[i] == nil {
			break
		}
		out, err := exec.Command("e2fsck", "-fn", img).CombinedOutput()
		c.Expect(err == nil, "%s written from Windows: e2fsck: %v\n%s", names[i], err, report.Tail(string(out), 3000))
		host := hostManifest(c, img, max(opts.Sector, 512))
		expectManifest(c, names[i]+" written from Windows, read by the host", seen[i], host)
		p := compareManifests(host, seen[i])
		c.Expect(len(p) == 0, "%s: the host reads %d differences from what Windows saw:\n%s", names[i], len(p),
			report.Head(strings.Join(p, "\n"), 4000))
		os.Remove(img)
	}
}

// ---- E3 ----

func ext4Names(c *harness.Ctx) {
	dir := c.Path("e3src")
	os.RemoveAll(dir)
	c.Must(os.MkdirAll(dir, 0o755), "making %s", dir)
	names := []string{
		"日本語のファイル名", "emoji 🎉🦀", "e\u0301 combining", "é precomposed", "Ελληνικά", "עברית", "한국어",
		"bad \xff\xfe bytes", "lone \xc3", "\xed\xa0\x80 surrogate", // invalid UTF-8
		"a:b", "q?", "star*", "pipe|", "lt<gt>", "quote\"", "back\\slash", "ctl\x01\x1f",
		strings.Repeat("n", 255), strings.Repeat("ü", 127) + "x", // 255 bytes
		"case", "CASE", "Case",
		"CON", "nul.txt", "com1", "LPT9.log", "AUX",
		"trailing dot.", "trailing space ", " leading space", "..dots", "...",
		"$MFT", "$Extend", "desktop.ini", "~$lock",
	}
	for i, n := range names {
		c.Must(os.WriteFile(filepath.Join(dir, n), []byte(strconv.Itoa(i)), 0o644), "writing %q", n)
	}
	c.Must(os.MkdirAll(filepath.Join(dir, "sub dir.", "ünï"), 0o755), "mkdir")
	c.Must(os.WriteFile(filepath.Join(dir, "sub dir.", "ünï", "deep\xff"), []byte("deep"), 0o644), "write")
	p := mkfsDir(c, "e3", dir, 64)
	want := hostManifest(c, p.img, 512)
	c.Expect(len(want) >= len(names), "the host core reads %d entries, made %d", len(want), len(names))
	disk := c.Path("e3.disk")
	_, err := image.MBRDisk(disk, []image.Part{{Source: p.img, Size: p.size, MBR: 0x83}}, diskSize([]e4part{p}), 512)
	c.Must(err, "making the disk")
	h := imageHash(c, disk)
	n := c.Attach("e3", disk, harness.DiskOpts{ReadOnly: true})
	l := ext4VolumesOn(c, n, 1, "names")[1].Letter()
	expectManifest(c, "names", want, c.Ext4Walk(l+`:\`))

	// by name through the Win32 path rules: the letter's root, case-insensitive fallback
	out := c.PS(fmt.Sprintf(`$r = @()
$r += "exact=" + (Get-Content -LiteralPath '%[1]s:\case')
$r += "upper=" + (Get-Content -LiteralPath '%[1]s:\CASE')
$r += "ci=" + (Get-Content -LiteralPath '%[1]s:\日本語のファイル名')
$r += "unique-ci=" + (Get-Content -LiteralPath '%[1]s:\ελληνικά' -ErrorAction SilentlyContinue)
$r += "con=" + [IO.File]::ReadAllText('\\?\%[1]s:\CON')
$r += "count=" + (Get-ChildItem -LiteralPath '%[1]s:\' -Force).Count
$r += "wild=" + (Get-ChildItem -Path '%[1]s:\ca*' -Force | Sort-Object Name -CaseSensitive | ForEach-Object Name) -join ','
$r`, l), 5*time.Minute).Stdout
	idx := func(n string) string {
		for i, x := range names {
			if x == n {
				return strconv.Itoa(i)
			}
		}
		return "?"
	}
	for _, w := range []string{"exact=" + idx("case"), "upper=" + idx("CASE"), "ci=" + idx("日本語のファイル名"),
		"unique-ci=" + idx("Ελληνικά"), "con=" + idx("CON")} {
		c.Expect(strings.Contains(out, w), "names: want %s in:\n%s", w, out)
	}
	c.Detach("e3")
	sameImage(c, disk, h, "names")
}

// ---- E6 ----

func ext4Links(c *harness.Ctx) {
	dir := c.Path("e6src")
	os.RemoveAll(dir)
	must := func(err error) { c.Must(err, "making the links tree") }
	must(os.MkdirAll(filepath.Join(dir, "d", "inner"), 0o755))
	must(os.WriteFile(filepath.Join(dir, "d", "inner", "f.txt"), []byte("through a link\n"), 0o644))
	must(os.WriteFile(filepath.Join(dir, "target.txt"), []byte("target\n"), 0o644))
	must(os.Symlink("target.txt", filepath.Join(dir, "rel")))
	must(os.Symlink("d/inner", filepath.Join(dir, "dirlink")))
	must(os.Symlink("../target.txt", filepath.Join(dir, "d", "up")))
	must(os.Symlink("/etc/passwd", filepath.Join(dir, "abs")))
	must(os.Symlink("missing", filepath.Join(dir, "dangling")))
	must(os.Symlink(strings.Repeat("s/", 200)+"x", filepath.Join(dir, "slow"))) // not in the inode
	must(os.Link(filepath.Join(dir, "target.txt"), filepath.Join(dir, "hard.txt")))
	must(syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644))
	p := mkfsDir(c, "e6", dir, 64)
	for _, cmd := range []string{"mknod chr c 1 3", "mknod blk b 8 1"} {
		out, err := exec.Command("debugfs", "-w", "-R", cmd, p.img).CombinedOutput()
		c.Must(err, "debugfs %s: %s", cmd, out)
	}
	want := hostManifest(c, p.img, 512)
	disk := c.Path("e6.disk")
	_, err := image.MBRDisk(disk, []image.Part{{Source: p.img, Size: p.size, MBR: 0x83}}, diskSize([]e4part{p}), 512)
	c.Must(err, "making the disk")
	h := imageHash(c, disk)
	n := c.Attach("e6", disk, harness.DiskOpts{ReadOnly: true})
	l := ext4VolumesOn(c, n, 1, "links")[1].Letter()
	got := c.Ext4Walk(l + `:\`)
	for path, e := range got {
		if e.Typ == 'c' || e.Typ == 'b' {
			e.Perm, e.UID, e.GID, e.Mtime, e.Nsec = want[path].Perm, want[path].UID, want[path].GID, want[path].Mtime, want[path].Nsec
		}
	}
	expectManifest(c, "links", want, got)

	out := c.PS(fmt.Sprintf(`$r = @()
$r += "rel=" + (Get-Content -LiteralPath '%[1]s:\rel')
$r += "dirlink=" + (Get-Content -LiteralPath '%[1]s:\dirlink\f.txt')
$r += "up=" + (Get-Content -LiteralPath '%[1]s:\d\up')
$r += "relattr=" + (Get-Item -LiteralPath '%[1]s:\rel' -Force).Attributes
$r += "target=" + (Get-Item -LiteralPath '%[1]s:\rel' -Force).Target
try { Get-Content -LiteralPath '%[1]s:\abs' -ErrorAction Stop; $r += "abs=read" } catch { $r += "abs=refused" }
try { Get-Content -LiteralPath '%[1]s:\dangling' -ErrorAction Stop; $r += "dangling=read" } catch { $r += "dangling=refused" }
try { [IO.File]::OpenRead('%[1]s:\fifo').Close(); $r += "fifo=opened" } catch { $r += "fifo=refused" }
$r += "ids=" + ((fsutil file queryfileid '%[1]s:\target.txt') -replace '\s','') + "/" + ((fsutil file queryfileid '%[1]s:\hard.txt') -replace '\s','')
$r += "rp=" + ((fsutil reparsepoint query '%[1]s:\abs') -join ' ')
$r`, l), 5*time.Minute).Stdout
	for _, w := range []string{"rel=target", "dirlink=through a link", "up=target", "relattr=", "ReparsePoint", "target=target.txt",
		"abs=refused", "dangling=refused", "fifo=refused"} {
		c.Expect(strings.Contains(out, w), "links: want %q in:\n%s", w, out)
	}
	c.Expect(strings.Contains(strings.ToLower(out), "0xa000001d"), "links: the absolute symlink isn't an LX symlink:\n%s", out)
	ids := regexpFind(`ids=(\S+)/(\S+)`, out)
	c.Expect(len(ids) == 3 && ids[1] == ids[2], "links: hard links have different file IDs:\n%s", out)
	c.Detach("e6")
	sameImage(c, disk, h, "links")
}

// ---- E14 ----

func ext4ReadOnly(c *harness.Ctx) {
	src := e4source(c, ext4img.Opts{SmallFiles: 20}, "small-x")
	p := mkfsDir(c, "e14", src, 64)
	disk := c.Path("e14.disk")
	_, err := image.MBRDisk(disk, []image.Part{{Source: p.img, Size: p.size, MBR: 0x83}}, diskSize([]e4part{p}), 512)
	c.Must(err, "making the disk")
	h := imageHash(c, disk)
	n := c.Attach("e14", disk, harness.DiskOpts{ReadOnly: true})
	l := ext4VolumesOn(c, n, 1, "read-only")[1].Letter()
	attempts := []struct{ what, script string }{
		{"create", `[IO.File]::Create('%[1]s:\new.txt').Close()`},
		{"mkdir", `[IO.Directory]::CreateDirectory('%[1]s:\newdir') | Out-Null`},
		{"write", `$f = [IO.File]::Open('%[1]s:\a.txt', 'Open', 'Write'); $f.Close()`},
		{"append", `[IO.File]::AppendAllText('%[1]s:\a.txt', 'x')`},
		{"delete", `[IO.File]::Delete('%[1]s:\a.txt'); if (-not (Test-Path '%[1]s:\a.txt')) { throw 'gone' } else { throw 'refused silently' }`},
		{"rename", `[IO.File]::Move('%[1]s:\a.txt', '%[1]s:\b.txt')`},
		{"attributes", `[IO.File]::SetAttributes('%[1]s:\a.txt', 'Hidden')`},
		{"times", `[IO.File]::SetLastWriteTime('%[1]s:\a.txt', [DateTime]::Now)`},
		{"rmdir", `[IO.Directory]::Delete('%[1]s:\emptydir')`},
		{"label", `cmd /c "label %[1]s: NEWLABEL" 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { 'ok' } else { throw 'refused' }`},
		{"overwrite", `[IO.File]::WriteAllText('%[1]s:\tiny', 'y')`},
	}
	for _, a := range attempts {
		r := c.PS(fmt.Sprintf("try { "+a.script+"; 'RESULT=allowed' } catch { 'RESULT=refused ' + $_.Exception.Message }", l), 2*time.Minute)
		c.Expect(strings.Contains(r.Stdout, "RESULT=refused"), "read-only: %s was allowed:\n%s", a.what, r.Stdout)
	}
	r := c.PS(fmt.Sprintf(`fsutil fsinfo volumeinfo %s: | Out-String`, l), time.Minute).Stdout
	c.Expect(strings.Contains(r, "Is ReadOnly"), "volumeinfo doesn't report a read-only volume:\n%s", r)
	c.Detach("e14")
	sameImage(c, disk, h, "read-only")
}

// ---- E15 ----

func ext4Removal(c *harness.Ctx) {
	src := e4source(c, ext4img.Opts{SmallFiles: 20}, "small-x")
	p := mkfsDir(c, "e15", src, 64)
	disk := c.Path("e15.disk")
	_, err := image.MBRDisk(disk, []image.Part{{Source: p.img, Size: p.size, MBR: 0x83}}, diskSize([]e4part{p}), 512)
	c.Must(err, "making the disk")
	n := c.Attach("e15", disk, harness.DiskOpts{})
	l := ext4VolumesOn(c, n, 1, "removal")[1].Letter()

	// a file held open vetoes safe removal
	pid := holdRead(c, l+`:\big5m`)
	out := ejector(c, "e15")
	c.Expect(strings.Contains(out, "EJECT_VETOED"), "safe removal wasn't vetoed with a file open:\n%s", out)
	c.Expect(c.PS(fmt.Sprintf("Test-Path %s:\\a.txt", l), time.Minute).Stdout != "", "the volume is gone after a vetoed removal")
	c.G.Kill(pid)
	time.Sleep(2 * time.Second)
	out = ejector(c, "e15")
	c.Expect(strings.Contains(out, "EJECT_OK"), "safe removal with nothing open failed:\n%s", out)
	c.Detach("e15")
	c.G.WaitDiskGone(vm.SerialOf("e15"), time.Minute)
	cleanFS(c, disk, "after the safe removal", true)

	// surprise removal with open files, a mapped section and a directory watch
	n = c.Attach("e15", disk, harness.DiskOpts{})
	again := ext4VolumesOn(c, n, 1, "removal, replugged")[1].Letter()
	c.Expect(again == l, "the volume came back at %s:, not %s:", again, l)
	pid, err = c.G.Spawn(fmt.Sprintf(`powershell -NoProfile -Command "$f = [IO.File]::OpenRead('%[1]s:\big5m'); `+
		`$w = New-Object IO.FileSystemWatcher '%[1]s:\'; $w.IncludeSubdirectories = $true; $w.EnableRaisingEvents = $true; `+
		`$m = [IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile('%[1]s:\sparse', 'Open', $null, 0, 'Read'); `+
		`$v = $m.CreateViewAccessor(0, 0, 'Read'); [void]$v.ReadByte(3145728); Start-Sleep 600"`, l))
	c.Must(err, "starting the holder")
	time.Sleep(8 * time.Second)
	c.Expect(c.G.Alive(pid), "the holder didn't start")
	c.Detach("e15")
	c.G.WaitDiskGone(vm.SerialOf("e15"), time.Minute)
	time.Sleep(3 * time.Second)
	c.PS(fmt.Sprintf("Get-ChildItem %s:\\ -ErrorAction SilentlyContinue | Out-Null; Get-Content %s:\\a.txt -ErrorAction SilentlyContinue | Out-Null", l, l), time.Minute)
	c.G.Kill(pid)
	// nothing was being written: consistent (not clean: it was mounted when it went)
	cleanFS(c, disk, "after the surprise removal", false)
}

// holdRead keeps a file open for reading in a guest process (HoldOpen opens for writing).
func holdRead(c *harness.Ctx, path string) int {
	pid, err := c.G.Spawn(fmt.Sprintf(`powershell -NoProfile -WindowStyle Hidden -Command "try { $f=[IO.File]::OpenRead('%s') } catch { exit 3 }; Start-Sleep 600"`, path))
	c.Must(err, "starting the holder of %s", path)
	for i := 0; i < 30 && !strings.Contains(c.PS(fmt.Sprintf(`(Get-Process -Id %d -ErrorAction SilentlyContinue).Handles -gt 0`, pid), time.Minute).Stdout, "True"); i++ {
		time.Sleep(time.Second)
	}
	time.Sleep(3 * time.Second)
	c.Expect(c.G.Alive(pid), "couldn't open %s to hold it", path)
	return pid
}

// ---- E11 ----

func ext4Corrupt(c *harness.Ctx) {
	c.Ext4ExpectCorruption = true
	src := e4source(c, ext4img.Opts{SmallFiles: 300}, "corrupt")
	bases := []e4part{
		mkfsDir(c, "e11a", src, 64),
		mkfsDir(c, "e11b", src, 64, "-O", "inline_data"),
		mkfsDir(c, "e11c", src, 64, "-t", "ext2", "-b", "1024"),
		mkfsDir(c, "e11d", src, 64, "-b", "1024", "-O", "^metadata_csum"),
	}
	r := rand.New(rand.NewSource(int64(c.Seed)))
	const perDisk = 8
	rounds := 3
	if s := os.Getenv("E4_GUEST_FUZZ_ROUNDS"); s != "" {
		rounds, _ = strconv.Atoi(s)
	}
	for round := 0; round < rounds; round++ {
		var parts []e4part
		for k := 0; k < perDisk; k++ {
			base := bases[(round*perDisk+k)%len(bases)]
			b, err := os.ReadFile(base.img)
			c.Must(err, "reading %s", base.img)
			for j := 0; j < 1+r.Intn(20); j++ {
				off := r.Intn(4 << 20)
				if r.Intn(3) == 0 {
					off = r.Intn(len(b))
				}
				b[off] ^= byte(1 + r.Intn(255))
			}
			bad := c.Path(fmt.Sprintf("e11_%d_%d.img", round, k))
			c.Must(os.WriteFile(bad, b, 0o644), "writing %s", bad)
			parts = append(parts, e4part{name: filepath.Base(bad), img: bad, size: base.size})
		}
		id := fmt.Sprintf("e11r%d", round)
		disk := gptDisk(c, id, parts, "8300")
		h := imageHash(c, disk)
		before := c.Bugchecks()
		n := c.Attach(id, disk, harness.DiskOpts{ReadOnly: true})
		time.Sleep(10 * time.Second) // the provider probes every partition
		vols := map[int]harness.Ext4Volume{}
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(3 * time.Second) {
			for _, v := range c.Ext4Volumes() {
				if v.Disk == n {
					vols[v.Part] = v
				}
			}
		}
		c.Logf("round %d: %d of %d damaged images mounted", round, len(vols), perDisk)
		for _, v := range vols {
			if l := v.Letter(); l != "" {
				// errors are expected; a hang or a crash isn't
				c.PS(fmt.Sprintf(`cmd /c "%s walk %s:\ > NUL 2> NUL"; "RC=$LASTEXITCODE"`, c.Tool("e4diag.exe"), l), 20*time.Minute)
			}
		}
		c.Detach(id)
		c.ExpectNoNewBugchecks(before)
		sameImage(c, disk, h, "corrupted images")
		os.Remove(disk)
		for _, p := range parts {
			os.Remove(p.img)
		}
	}
}
