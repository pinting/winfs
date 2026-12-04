// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"winvol.test/internal/hostexec"
	"winvol.test/internal/image"
	"winvol.test/internal/report"
)

// Ext4 is ext4 under WinExt4: made by e2fsprogs' mkfs.ext4 (with files, from a directory:
// mkfs.ext4 -d), checked by e2fsck -fn and read back by debugfs rdump, all independent of
// the driver. Windows can't format ext4 or chkdsk it: volumes are always made on the host.
//
// Variants share the code and differ in mkfs options (the feature matrix): "ext4" is
// mkfs.ext4's default, as current distributions make it.
type Ext4 struct {
	name string
	opts []string // extra mkfs.ext4 options
}

func init() {
	register(Ext4{name: "ext4"})
}

func (e Ext4) Name() string  { return e.name }
func (Ext4) Windows() string { return "ext4" }
func (Ext4) Caps() Caps {
	return Caps{Journaled: true, Sparse: true, HostFiles: true, HostOnly: true, PartType: 0x83, OwnVolumes: true}
}

// Mkfs makes the file system; files (paths with / for subdirectories) are put in by
// mkfs.ext4 -d. The block size is at least the sector size.
func (e Ext4) Mkfs(img string, size int64, label string, sector int, files image.Files) error {
	if err := image.Sparse(img, size); err != nil {
		return err
	}
	args := []string{"-F", "-q", "-L", label, "-E", "root_owner=0:0"}
	if sector > 1024 {
		args = append(args, "-b", strconv.Itoa(max(sector, 4096)))
	}
	args = append(args, e.opts...)
	if len(files) > 0 {
		src, err := os.MkdirTemp(filepath.Dir(img), "ext4src-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(src)
		for name, data := range files {
			p := filepath.Join(src, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(p, data, 0o644); err != nil {
				return err
			}
		}
		args = append(args, "-d", src)
	}
	args = append(args, img)
	r, err := hostexec.Run(nil, 0, append([]string{"mkfs.ext4"}, args...)...)
	if err != nil {
		return err
	}
	if r.Code != 0 {
		return fmt.Errorf("mkfs.ext4 %s: %s", strings.Join(args, " "), report.Tail(r.Output(), 1500))
	}
	return nil
}

// Check runs e2fsck -fn (forced, read-only): exit code 0 is a clean file system.
func (Ext4) Check(img string) (bool, string, error) {
	r, err := hostexec.Run(nil, 0, "e2fsck", "-fn", img)
	if err != nil {
		return false, "", err
	}
	return r.Code == 0, r.Output(), nil
}

// Read extracts every file with debugfs rdump. Symlinks appear as "symlink:" + their
// target instead of a hash; lost+found (made by mkfs) is left out.
func (Ext4) Read(img, work string) (image.Tree, error) {
	out, err := os.MkdirTemp(work, "ext4x-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(out)
	r, err := hostexec.Run(nil, 0, "debugfs", "-R", "rdump / "+out, img)
	if err != nil {
		return nil, err
	}
	// rdump restores owners, which needs root; anything else it complains about is an error
	var problems []string
	for _, l := range strings.Split(r.Output(), "\n") {
		if strings.HasPrefix(l, "rdump:") && !strings.Contains(l, "while changing ownership") {
			problems = append(problems, l)
		}
	}
	if r.Code != 0 || len(problems) > 0 {
		return nil, fmt.Errorf("debugfs rdump of %s: %s", img, report.Tail(strings.Join(problems, "\n"), 1500))
	}
	t := image.Tree{}
	err = filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(out, p)
		rel = filepath.ToSlash(rel)
		if rel == "lost+found" && d.IsDir() {
			return filepath.SkipDir
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			t[rel] = "symlink:" + target
		case d.Type().IsRegular():
			h, err := image.FileSHA256(p)
			if err != nil {
				return err
			}
			t[rel] = h
		}
		return nil
	})
	return t, err
}

// VerifyLayout checks the primary superblock (it must describe the whole volume) and the
// backup in group 1.
func (Ext4) VerifyLayout(read func(off, n int64) ([]byte, error), size int64, sector int) error {
	sb, err := read(1024, 1024)
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	if le.Uint16(sb[56:]) != 0xEF53 {
		return fmt.Errorf("no ext4 superblock at byte 1024")
	}
	bs := int64(1024) << le.Uint32(sb[24:])
	blocks := int64(le.Uint32(sb[4:]))
	if le.Uint32(sb[96:])&0x80 != 0 { // INCOMPAT_64BIT
		blocks |= int64(le.Uint32(sb[0x150:])) << 32
	}
	perGroup := int64(le.Uint32(sb[32:]))
	if blocks*bs > size || blocks*bs < size-perGroup*bs {
		return fmt.Errorf("superblock: %d blocks of %d bytes for a %d-byte volume", blocks, bs, size)
	}
	first := int64(le.Uint32(sb[20:])) // s_first_data_block: 1 with 1 KiB blocks
	off := (first + perGroup) * bs
	if blocks <= first+perGroup {
		return nil // one group only
	}
	b, err := read(off, 1024)
	if err != nil {
		return err
	}
	if le.Uint16(b[56:]) != 0xEF53 || le.Uint16(b[90:]) != 1 { // s_block_group_nr
		return fmt.Errorf("no backup superblock of group 1 at byte %d", off)
	}
	return nil
}

func (Ext4) ChkdskTolerates(string) (bool, string) { return false, "" }
