// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package ext4img makes the ext4 test images: a source tree with the cases ext4 must get
// right (sizes around block boundaries, holes, deep extent trees, files over 4 GiB,
// symlinks, hard links, FIFOs, unicode and long names, xattrs), a matrix of mkfs.ext4
// profiles over it, and the manifest format of e4walk (the core built for the host),
// which the guest's e4diag walk writes too. The host unit tests and the VM tests share it.
package ext4img

import (
	"bufio"
	"fmt"
	"hash/crc32"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

var castag = crc32.MakeTable(crc32.Castagnoli)

// CrcOf is the manifest's content checksum (crc32c).
func CrcOf(b []byte) string { return fmt.Sprintf("%08x", crc32.Checksum(b, castag)) }

// Pattern is n bytes of deterministic data.
func Pattern(seed, n int) []byte {
	r := rand.New(rand.NewSource(int64(seed)))
	b := make([]byte, n)
	r.Read(b)
	return b
}

// Opts selects optional parts of the source tree.
type Opts struct {
	LongNames  int  // files with 200-byte names in "long/" (htree depth)
	BigXattr   bool // an 8000-byte xattr (needs ea_inode)
	NoXattr    bool
	Casefold   bool // a "cf" directory for casefolding
	SmallFiles int  // files in "big/"
}

type srcErr struct{ err error }

// MakeSource writes the tree mkfs.ext4 -d copies.
func MakeSource(root string, o Opts) (err error) {
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(srcErr); ok {
				err = e.err
				return
			}
			panic(r)
		}
	}()
	must := func(err error) {
		if err != nil {
			panic(srcErr{err})
		}
	}
	write := func(p string, data []byte) {
		full := filepath.Join(root, p)
		must(os.MkdirAll(filepath.Dir(full), 0o755))
		must(os.WriteFile(full, data, 0o644))
	}
	must(os.MkdirAll(root, 0o755))
	write("a.txt", []byte("hello\n"))
	write("empty", nil)
	write("tiny", []byte("x"))
	write("fifty", Pattern(1, 50))   // fits inline (60 bytes)
	write("seventy", Pattern(2, 70)) // doesn't
	for i, n := range []int{511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 65535, 65536, 65537} {
		write(fmt.Sprintf("sizes/s%d", n), Pattern(10+i, n))
	}
	write("dir/sub/deep/file.bin", Pattern(3, 300000))
	write("big5m", Pattern(4, 5<<20))
	must(os.MkdirAll(filepath.Join(root, "emptydir"), 0o755))
	// holes
	sp := filepath.Join(root, "sparse")
	f, err := os.Create(sp)
	must(err)
	_, err = f.WriteAt([]byte("start"), 0)
	must(err)
	_, err = f.WriteAt([]byte("middle"), 3<<20)
	must(err)
	_, err = f.WriteAt([]byte("end"), 10<<20)
	must(err)
	must(f.Close())
	// fragmented: data in every other 4 KiB block (many extents: a deeper extent tree)
	f, err = os.Create(filepath.Join(root, "frag"))
	must(err)
	for i := 0; i < 1200; i++ {
		_, err = f.WriteAt(Pattern(100+i, 4096), int64(i)*8192)
		must(err)
	}
	must(f.Close())
	// over 4 GiB, mostly a hole (triple indirect blocks with 1 KiB blocks)
	f, err = os.Create(filepath.Join(root, "huge"))
	must(err)
	_, err = f.WriteAt([]byte("head"), 0)
	must(err)
	_, err = f.WriteAt([]byte("tail"), 5<<30)
	must(err)
	must(f.Close())
	// links
	must(os.Symlink("a.txt", filepath.Join(root, "short")))
	must(os.Symlink(strings.Repeat("x", 100)+"/long/target/path", filepath.Join(root, "longlink")))
	must(os.Symlink(strings.Repeat("y", 1000), filepath.Join(root, "verylonglink")))
	must(os.Link(filepath.Join(root, "dir/sub/deep/file.bin"), filepath.Join(root, "hard")))
	must(syscall.Mkfifo(filepath.Join(root, "fifo"), 0o640))
	// names
	write("ünïcødé ✓ 日本語 🎉", []byte("u"))
	write(strings.Repeat("n", 255), []byte("255"))
	write("UPPER", []byte("upper"))
	write("upper", []byte("lower"))
	write("with space.and.dots...", []byte("d"))
	write("perm/ro", []byte("ro"))
	must(os.Chmod(filepath.Join(root, "perm/ro"), 0o444))
	write("perm/exec", []byte("#!/bin/sh\n"))
	must(os.Chmod(filepath.Join(root, "perm/exec"), 0o755))
	for i := 0; i < o.SmallFiles; i++ {
		write(fmt.Sprintf("big/file_%d", i), []byte(strconv.Itoa(i)))
	}
	for i := 0; i < o.LongNames; i++ {
		write(fmt.Sprintf("long/%0200d", i), nil)
	}
	if o.Casefold {
		write("cf/Hello.txt", []byte("hi"))
		write("cf/STRASSE", []byte("s"))
		write("cf/ÉCOLE", []byte("e"))
		for i := 0; i < 400; i++ {
			write(fmt.Sprintf("cf/Mixed_Case_%d", i), nil)
		}
	}
	if !o.NoXattr {
		x := filepath.Join(root, "xattrs")
		must(os.WriteFile(x, []byte("x"), 0o644))
		must(syscall.Setxattr(x, "user.small", []byte("v"), 0))
		must(syscall.Setxattr(x, "user.medium", Pattern(5, 200), 0))
		must(syscall.Setxattr(x, "user.empty", nil, 0))
		if o.BigXattr {
			must(syscall.Setxattr(x, "user.big", Pattern(6, 8000), 0))
		}
		must(os.MkdirAll(filepath.Join(root, "xdir"), 0o755))
		must(syscall.Setxattr(filepath.Join(root, "xdir"), "user.d", []byte("dir"), 0))
	}
	return nil
}

// Profile is one image of the matrix.
type Profile struct {
	Name   string
	Mkfs   []string
	SizeMB int
	Sector int // the device's sector size (0: 512)
	O      Opts
	// after Mkfs: debugfs -w commands, then e2fsck -fyD when Rehash is set
	Debugfs []string
	Rehash  bool
	Fix     bool     // e2fsck -fy after Mkfs: mkfs -d leaves quota usage and EA inode i_blocks wrong
	Tune    []string // tune2fs arguments after mkfs
}

// SourceKey names the source tree variant a profile needs (profiles with the same key
// share one tree).
func (p Profile) SourceKey() string {
	switch {
	case p.O.Casefold:
		return "cf"
	case p.O.LongNames > 0:
		return "long"
	case p.O.BigXattr:
		return "ea"
	}
	return "base"
}

// Profiles is the image matrix.
func Profiles() []Profile {
	base := Opts{SmallFiles: 600}
	withLong := base
	withLong.LongNames = 3000
	ea := base
	ea.BigXattr = true
	cf := base
	cf.Casefold = true
	return []Profile{
		{Name: "default", SizeMB: 128, O: base},
		{Name: "4k-sectors", SizeMB: 128, Sector: 4096, O: base},
		{Name: "1k", Mkfs: []string{"-b", "1024"}, SizeMB: 128, O: base},
		{Name: "2k", Mkfs: []string{"-b", "2048"}, SizeMB: 128, O: base},
		{Name: "64k", Mkfs: []string{"-b", "65536"}, SizeMB: 512, O: base},
		{Name: "inode128", Mkfs: []string{"-I", "128"}, SizeMB: 128, O: base},
		{Name: "inode1024", Mkfs: []string{"-I", "1024"}, SizeMB: 128, O: base},
		{Name: "ext2", Mkfs: []string{"-t", "ext2"}, SizeMB: 128, O: base},
		{Name: "ext2-1k", Mkfs: []string{"-t", "ext2", "-b", "1024"}, SizeMB: 128, O: base},
		{Name: "ext3", Mkfs: []string{"-t", "ext3"}, SizeMB: 128, O: base},
		{Name: "32bit-nocsum", Mkfs: []string{"-O", "^64bit,^metadata_csum"}, SizeMB: 128, O: base},
		{Name: "noflex", Mkfs: []string{"-O", "^flex_bg"}, SizeMB: 128, O: base},
		{Name: "meta_bg", Mkfs: []string{"-O", "meta_bg,^resize_inode"}, SizeMB: 128, O: base},
		{Name: "bigalloc", Mkfs: []string{"-O", "bigalloc", "-C", "16384"}, SizeMB: 256, O: base},
		{Name: "inline_data", Mkfs: []string{"-O", "inline_data"}, SizeMB: 128, O: base},
		{Name: "nojournal", Mkfs: []string{"-O", "^has_journal"}, SizeMB: 128, O: base},
		{Name: "sparse_super2", Mkfs: []string{"-O", "sparse_super2"}, SizeMB: 128, O: base},
		{Name: "quota", Mkfs: []string{"-O", "quota,project"}, SizeMB: 128, O: base, Fix: true},
		{Name: "quota-ea", Mkfs: []string{"-O", "quota,project,ea_inode"}, SizeMB: 128, O: ea, Fix: true},
		{Name: "mmp", Mkfs: []string{"-O", "mmp"}, SizeMB: 128, O: base},
		{Name: "encrypt-verity", Mkfs: []string{"-O", "encrypt,verity"}, SizeMB: 128, O: base},
		{Name: "ea_inode", Mkfs: []string{"-O", "ea_inode"}, SizeMB: 128, O: ea, Fix: true},
		{Name: "htree-1k", Mkfs: []string{"-b", "1024"}, SizeMB: 256, O: withLong, Rehash: true},
		{Name: "htree-4k", SizeMB: 128, O: withLong, Rehash: true},
		{Name: "htree-tea-unsigned-nocsum", Mkfs: []string{"-O", "^metadata_csum"}, SizeMB: 128, O: withLong,
			Tune: []string{"-E", "hash_alg=tea"}, Debugfs: []string{"set_super_value flags 2"}, Rehash: true},
		{Name: "htree-legacy", SizeMB: 128, O: withLong, Tune: []string{"-E", "hash_alg=legacy"}, Rehash: true},
		{Name: "casefold", Mkfs: []string{"-O", "casefold"}, SizeMB: 128, O: cf,
			Debugfs: []string{"set_inode_field /cf flags 0x40000000"}, Rehash: true},
		{Name: "casefold-strict", Mkfs: []string{"-O", "casefold", "-E", "encoding_flags=strict"}, SizeMB: 128, O: cf,
			Debugfs: []string{"set_inode_field /cf flags 0x40000000"}, Rehash: true},
		{Name: "timestamps-devices", SizeMB: 128, O: base, Debugfs: []string{
			"set_inode_field /a.txt mtime 0x80000000",
			"set_inode_field /a.txt mtime_extra 0x5",
			"set_inode_field /tiny mtime 0xffffffff",
			"set_inode_field /tiny mtime_extra 0x0",
			"set_inode_field /empty mtime 0x7fffffff",
			"set_inode_field /empty mtime_extra 0xfffffffb",
			"mknod null c 1 3",
			"mknod sda b 8 0",
			"mknod bigdev c 300 1000",
		}},
		{Name: "journal-replay", SizeMB: 128, O: base},
	}
}

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		s := string(out)
		if len(s) > 3000 {
			s = "..." + s[len(s)-3000:]
		}
		return s, fmt.Errorf("%s %s: %v\n%s", name, strings.Join(args, " "), err, s)
	}
	return string(out), nil
}

// Build makes the profile's image (img, a new file) from the source tree src.
func Build(p Profile, src, img string) error {
	os.Remove(img)
	f, err := os.Create(img)
	if err != nil {
		return err
	}
	f.Truncate(int64(p.SizeMB) << 20)
	f.Close()
	args := append([]string{"-F", "-q", "-L", "e4test"}, p.Mkfs...)
	args = append(args, "-d", src, img)
	if _, err := run("mkfs.ext4", args...); err != nil {
		return err
	}
	if p.Fix {
		exec.Command("e2fsck", "-fy", img).Run()
	}
	if p.Tune != nil {
		if _, err := run("tune2fs", append(p.Tune, img)...); err != nil {
			return err
		}
	}
	for _, c := range p.Debugfs {
		if _, err := run("debugfs", "-w", "-R", c, img); err != nil {
			return err
		}
	}
	if p.Rehash {
		exec.Command("e2fsck", "-fyD", img).Run()
	}
	_, err = run("e2fsck", "-fn", img)
	return err
}

// DirtyJournal logs a transaction with debugfs that replaces a.txt's data block with
// "J"s, leaving the journal to be recovered (needs_recovery).
func DirtyJournal(img string) error {
	stat, err := run("debugfs", "-R", "stat /a.txt", img)
	if err != nil {
		return err
	}
	i := strings.Index(stat, "(0):")
	if i < 0 {
		return fmt.Errorf("no extent in\n%s", stat)
	}
	blk := strings.Fields(stat[i+4:])[0]
	bs, err := run("sh", "-c", "dumpe2fs -h "+img+" 2>/dev/null | sed -n 's/^Block size: *//p'")
	if err != nil {
		return err
	}
	n, _ := strconv.Atoi(strings.TrimSpace(bs))
	dataFile := img + ".blk"
	defer os.Remove(dataFile)
	if err := os.WriteFile(dataFile, []byte(strings.Repeat("J", n)), 0o644); err != nil {
		return err
	}
	if _, err := run("debugfs", "-w", "-R", "jo", img); err != nil {
		return err
	}
	if _, err := run("sh", "-c", fmt.Sprintf("printf 'jo\\njw -b %s %s\\njc\\n' | debugfs -w -f - %s", blk, dataFile, img)); err != nil {
		return err
	}
	out, err := run("dumpe2fs", "-h", img)
	if err != nil {
		return err
	}
	if !strings.Contains(out, "needs_recovery") {
		return fmt.Errorf("debugfs didn't leave a journal to recover")
	}
	return nil
}

// BuildWalker builds e4walk (the core for the host, tests/unit/ext4/host) into out;
// sanitize adds ASan and UBSan.
func BuildWalker(repo, out string, sanitize bool) error {
	core := filepath.Join(repo, "ext4", "src", "core")
	host := filepath.Join(repo, "tests", "unit", "ext4", "host")
	args := []string{"-O1", "-g", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-sign-compare", "-Werror",
		"-I" + core, "-I" + host, "-o", out}
	if sanitize {
		args = append(args, "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer")
	}
	srcs, _ := filepath.Glob(filepath.Join(core, "*.c"))
	hsrcs, _ := filepath.Glob(filepath.Join(host, "*.c"))
	args = append(args, hsrcs...)
	args = append(args, srcs...)
	args = append(args, "-lpthread")
	if o, err := exec.Command("gcc", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("building e4walk: %v\n%s", err, o)
	}
	return nil
}

// ---------------------------------------------------------------------------
// The manifest: path, type, perm, uid, gid, ino, size, content, xattrs, mtime, links
// ---------------------------------------------------------------------------

// Entry is one manifest line.
type Entry struct {
	Typ     byte // f d l c b p s
	Perm    uint32
	UID     uint32
	GID     uint32
	Size    int64
	Content string // crc32c, or ->target, or major,minor
	Xattrs  string // user.* only, sorted
	Mtime   int64
	Nsec    int64 // -1: don't compare
	Ino     uint64
	Links   uint32
}

// Tree is a manifest by path.
type Tree map[string]*Entry

// Parse reads a manifest.
func Parse(out string) (Tree, error) {
	tr := Tree{}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 11 {
			return nil, fmt.Errorf("bad manifest line %q", line)
		}
		perm, _ := strconv.ParseUint(f[2], 8, 32)
		uid, _ := strconv.ParseUint(f[3], 10, 32)
		gid, _ := strconv.ParseUint(f[4], 10, 32)
		ino, _ := strconv.ParseUint(f[5], 10, 64)
		size, _ := strconv.ParseInt(f[6], 10, 64)
		sec, nsec, _ := strings.Cut(f[9], ".")
		s, _ := strconv.ParseInt(sec, 10, 64)
		ns, _ := strconv.ParseInt(nsec, 10, 64)
		links, _ := strconv.ParseUint(f[10], 10, 32)
		tr[f[0]] = &Entry{Typ: f[1][0], Perm: uint32(perm), UID: uint32(uid), GID: uint32(gid), Ino: ino, Size: size,
			Content: f[7], Xattrs: UserOnly(f[8]), Mtime: s, Nsec: ns, Links: uint32(links)}
	}
	return tr, sc.Err()
}

// UserOnly keeps the user.* xattrs of a manifest's xattr field.
func UserOnly(x string) string {
	if x == "-" {
		return x
	}
	var keep []string
	for _, a := range strings.Split(x, ";") {
		if strings.HasPrefix(a, "user.") {
			keep = append(keep, a)
		}
	}
	if len(keep) == 0 {
		return "-"
	}
	return strings.Join(keep, ";")
}

// UserXattrs is a host file's user.* xattrs in the manifest's format.
func UserXattrs(p string) string {
	buf := make([]byte, 65536)
	n, err := syscall.Listxattr(p, buf)
	if err != nil || n == 0 {
		return "-"
	}
	var names []string
	for _, name := range strings.Split(string(buf[:n]), "\x00") {
		if !strings.HasPrefix(name, "user.") {
			continue
		}
		v := make([]byte, 65536)
		vn, err := syscall.Getxattr(p, name, v)
		if err != nil {
			continue
		}
		names = append(names, fmt.Sprintf("%s=%d:%s", name, vn, CrcOf(v[:vn])))
	}
	if len(names) == 0 {
		return "-"
	}
	sortStrings(names)
	return strings.Join(names, ";")
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
