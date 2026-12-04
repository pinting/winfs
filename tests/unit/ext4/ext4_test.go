// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package ext4unit tests WinExt4's ext4 core on the host: the core is built for Linux
// with the sanitizers (host/e4walk.c) and reads images e2fsprogs made from a source
// tree, over a matrix of mkfs options; everything it reads must match the source.
package ext4unit

import (
	"bufio"
	"bytes"
	"fmt"
	"hash/crc32"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

var (
	toolOnce sync.Once
	toolPath string
	toolErr  error
	castag   = crc32.MakeTable(crc32.Castagnoli)
)

func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}

// e4walk builds the walker once per test run.
func e4walk(t *testing.T) string {
	t.Helper()
	for _, tool := range []string{"gcc", "mkfs.ext4", "e2fsck", "debugfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("missing " + tool)
		}
	}
	toolOnce.Do(func() {
		root := repoRoot()
		core := filepath.Join(root, "ext4", "src", "core")
		host := filepath.Join(root, "tests", "unit", "ext4", "host")
		dir, err := os.MkdirTemp("", "e4walk-")
		if err != nil {
			toolErr = err
			return
		}
		toolPath = filepath.Join(dir, "e4walk")
		args := []string{"-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
			"-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-sign-compare", "-Werror", "-I" + core, "-I" + host, "-o", toolPath}
		srcs, _ := filepath.Glob(filepath.Join(core, "*.c"))
		hsrcs, _ := filepath.Glob(filepath.Join(host, "*.c"))
		args = append(args, hsrcs...)
		args = append(args, srcs...)
		args = append(args, "-lpthread")
		out, err := exec.Command("gcc", args...).CombinedOutput()
		if err != nil {
			toolErr = fmt.Errorf("building e4walk: %v\n%s", err, out)
		}
	})
	if toolErr != nil {
		t.Fatal(toolErr)
	}
	return toolPath
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, tail(string(out)))
	}
	return string(out)
}

func tail(s string) string {
	if len(s) > 4000 {
		return "..." + s[len(s)-4000:]
	}
	return s
}

// ---------------------------------------------------------------------------
// The source tree and what the core must read back
// ---------------------------------------------------------------------------

type entry struct {
	typ     byte // f d l c b p s
	perm    uint32
	uid     uint32
	gid     uint32
	size    int64
	content string // crc32c, or ->target, or major,minor
	xattrs  string // user.* only, sorted
	mtime   int64
	nsec    int64 // -1: don't compare
	ino     uint64
}

type tree map[string]*entry

type opts struct {
	longNames  int  // files with 200-byte names in "long/" (htree depth)
	bigXattr   bool // an 8000-byte xattr (needs ea_inode)
	noXattr    bool
	casefold   bool // a "cf" directory for casefolding
	smallFiles int  // files in "big/"
}

func crcOf(b []byte) string { return fmt.Sprintf("%08x", crc32.Checksum(b, castag)) }

func pattern(seed, n int) []byte {
	r := rand.New(rand.NewSource(int64(seed)))
	b := make([]byte, n)
	r.Read(b)
	return b
}

// makeSource writes the tree mkfs.ext4 -d copies.
func makeSource(t *testing.T, root string, o opts) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string, data []byte) {
		t.Helper()
		full := filepath.Join(root, p)
		must(os.MkdirAll(filepath.Dir(full), 0o755))
		must(os.WriteFile(full, data, 0o644))
	}
	must(os.MkdirAll(root, 0o755))
	write("a.txt", []byte("hello\n"))
	write("empty", nil)
	write("tiny", []byte("x"))
	write("fifty", pattern(1, 50))   // fits inline (60 bytes)
	write("seventy", pattern(2, 70)) // doesn't
	for i, n := range []int{511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 65535, 65536, 65537} {
		write(fmt.Sprintf("sizes/s%d", n), pattern(10+i, n))
	}
	write("dir/sub/deep/file.bin", pattern(3, 300000))
	write("big5m", pattern(4, 5<<20))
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
		_, err = f.WriteAt(pattern(100+i, 4096), int64(i)*8192)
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
	for i := 0; i < o.smallFiles; i++ {
		write(fmt.Sprintf("big/file_%d", i), []byte(strconv.Itoa(i)))
	}
	for i := 0; i < o.longNames; i++ {
		write(fmt.Sprintf("long/%0200d", i), nil)
	}
	if o.casefold {
		write("cf/Hello.txt", []byte("hi"))
		write("cf/STRASSE", []byte("s"))
		write("cf/ÉCOLE", []byte("e"))
		for i := 0; i < 400; i++ {
			write(fmt.Sprintf("cf/Mixed_Case_%d", i), nil)
		}
	}
	if !o.noXattr {
		x := filepath.Join(root, "xattrs")
		must(os.WriteFile(x, []byte("x"), 0o644))
		must(syscall.Setxattr(x, "user.small", []byte("v"), 0))
		must(syscall.Setxattr(x, "user.medium", pattern(5, 200), 0))
		must(syscall.Setxattr(x, "user.empty", nil, 0))
		if o.bigXattr {
			must(syscall.Setxattr(x, "user.big", pattern(6, 8000), 0))
		}
		must(os.MkdirAll(filepath.Join(root, "xdir"), 0o755))
		must(syscall.Setxattr(filepath.Join(root, "xdir"), "user.d", []byte("dir"), 0))
	}
}

// expect reads the source tree as the core should see it.
func expect(t *testing.T, root string) tree {
	t.Helper()
	out := tree{}
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		st := fi.Sys().(*syscall.Stat_t)
		e := &entry{perm: uint32(st.Mode & 0o7777), uid: st.Uid, gid: st.Gid, size: st.Size,
			mtime: st.Mtim.Sec, nsec: -1, ino: st.Ino, content: "-", xattrs: "-"}
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFREG:
			e.typ = 'f'
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			e.content = crcOf(b)
		case syscall.S_IFDIR:
			e.typ = 'd'
			e.size = -1 // directory sizes differ
		case syscall.S_IFLNK:
			e.typ = 'l'
			target, _ := os.Readlink(p)
			e.content = "->" + target
		case syscall.S_IFIFO:
			e.typ = 'p'
			e.size = 0
		}
		if e.typ != 'l' {
			e.xattrs = userXattrs(p)
		}
		out[filepath.ToSlash(rel)] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func userXattrs(p string) string {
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
		names = append(names, fmt.Sprintf("%s=%d:%s", name, vn, crcOf(v[:vn])))
	}
	if len(names) == 0 {
		return "-"
	}
	sort.Strings(names)
	return strings.Join(names, ";")
}

// parse reads e4walk's manifest.
func parse(t *testing.T, out string) tree {
	t.Helper()
	tr := tree{}
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 11 {
			t.Fatalf("bad manifest line %q", sc.Text())
		}
		perm, _ := strconv.ParseUint(f[2], 8, 32)
		uid, _ := strconv.ParseUint(f[3], 10, 32)
		gid, _ := strconv.ParseUint(f[4], 10, 32)
		ino, _ := strconv.ParseUint(f[5], 10, 64)
		size, _ := strconv.ParseInt(f[6], 10, 64)
		sec, nsec, _ := strings.Cut(f[9], ".")
		s, _ := strconv.ParseInt(sec, 10, 64)
		ns, _ := strconv.ParseInt(nsec, 10, 64)
		e := &entry{typ: f[1][0], perm: uint32(perm), uid: uint32(uid), gid: uint32(gid), ino: ino, size: size,
			content: f[7], xattrs: userOnly(f[8]), mtime: s, nsec: ns}
		tr[f[0]] = e
	}
	return tr
}

func userOnly(x string) string {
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

func compare(t *testing.T, want, got tree) {
	t.Helper()
	var problems []string
	for p, w := range want {
		g, ok := got[p]
		if !ok {
			problems = append(problems, "missing: "+p)
			continue
		}
		diff := func(what string, a, b any) {
			problems = append(problems, fmt.Sprintf("%s: %s %v, want %v", p, what, b, a))
		}
		if w.typ != g.typ {
			diff("type", string(w.typ), string(g.typ))
			continue
		}
		if w.perm != g.perm {
			diff("permissions", fmt.Sprintf("%o", w.perm), fmt.Sprintf("%o", g.perm))
		}
		if w.uid != g.uid || w.gid != g.gid {
			diff("owner", fmt.Sprintf("%d:%d", w.uid, w.gid), fmt.Sprintf("%d:%d", g.uid, g.gid))
		}
		if w.size >= 0 && w.size != g.size {
			diff("size", w.size, g.size)
		}
		if w.content != g.content {
			diff("content", w.content, g.content)
		}
		if w.xattrs != g.xattrs {
			diff("xattrs", w.xattrs, g.xattrs)
		}
		if w.mtime != g.mtime || (w.nsec >= 0 && w.nsec != g.nsec) {
			diff("mtime", fmt.Sprintf("%d.%d", w.mtime, w.nsec), fmt.Sprintf("%d.%d", g.mtime, g.nsec))
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			problems = append(problems, "extra: "+p)
		}
	}
	// hard links: paths sharing an inode in the source share one in the image
	groups := map[uint64][]string{}
	for p, w := range want {
		if w.typ != 'd' && w.ino != 0 {
			groups[w.ino] = append(groups[w.ino], p)
		}
	}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		var ino uint64
		for i, p := range g {
			if e, ok := got[p]; ok {
				if i == 0 {
					ino = e.ino
				} else if e.ino != ino {
					problems = append(problems, fmt.Sprintf("hard links %v aren't one inode", g))
				}
			}
		}
	}
	sort.Strings(problems)
	if len(problems) > 30 {
		problems = append(problems[:30], fmt.Sprintf("... %d more", len(problems)-30))
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// ---------------------------------------------------------------------------
// The matrix
// ---------------------------------------------------------------------------

type profile struct {
	name   string
	mkfs   []string
	sizeMB int
	sector int
	o      opts
	// after mkfs: debugfs -w commands, then e2fsck -fyD when rehash is set
	debugfs []string
	rehash  bool
	fix     bool     // e2fsck -fy after mkfs: mkfs -d leaves quota usage and EA inode i_blocks wrong
	tune    []string // tune2fs arguments after mkfs
	// adjusts the expectation
	adjust func(t *testing.T, img string, want tree)
	// extra checks with the walker
	check func(t *testing.T, walker, img string)
}

func profiles() []profile {
	base := opts{smallFiles: 600}
	withLong := base
	withLong.longNames = 3000
	ea := base
	ea.bigXattr = true
	cf := base
	cf.casefold = true
	return []profile{
		{name: "default", sizeMB: 128, o: base},
		{name: "4k-sectors", sizeMB: 128, sector: 4096, o: base},
		{name: "1k", mkfs: []string{"-b", "1024"}, sizeMB: 128, o: base},
		{name: "2k", mkfs: []string{"-b", "2048"}, sizeMB: 128, o: base},
		{name: "64k", mkfs: []string{"-b", "65536"}, sizeMB: 512, o: base},
		{name: "inode128", mkfs: []string{"-I", "128"}, sizeMB: 128, o: base},
		{name: "inode1024", mkfs: []string{"-I", "1024"}, sizeMB: 128, o: base},
		{name: "ext2", mkfs: []string{"-t", "ext2"}, sizeMB: 128, o: base},
		{name: "ext2-1k", mkfs: []string{"-t", "ext2", "-b", "1024"}, sizeMB: 128, o: base},
		{name: "ext3", mkfs: []string{"-t", "ext3"}, sizeMB: 128, o: base},
		{name: "32bit-nocsum", mkfs: []string{"-O", "^64bit,^metadata_csum"}, sizeMB: 128, o: base},
		{name: "noflex", mkfs: []string{"-O", "^flex_bg"}, sizeMB: 128, o: base},
		{name: "meta_bg", mkfs: []string{"-O", "meta_bg,^resize_inode"}, sizeMB: 128, o: base},
		{name: "bigalloc", mkfs: []string{"-O", "bigalloc", "-C", "16384"}, sizeMB: 256, o: base},
		{name: "inline_data", mkfs: []string{"-O", "inline_data"}, sizeMB: 128, o: base},
		{name: "nojournal", mkfs: []string{"-O", "^has_journal"}, sizeMB: 128, o: base},
		{name: "sparse_super2", mkfs: []string{"-O", "sparse_super2"}, sizeMB: 128, o: base},
		{name: "quota", mkfs: []string{"-O", "quota,project"}, sizeMB: 128, o: base, fix: true},
		{name: "mmp", mkfs: []string{"-O", "mmp"}, sizeMB: 128, o: base},
		{name: "encrypt-verity", mkfs: []string{"-O", "encrypt,verity"}, sizeMB: 128, o: base},
		{name: "ea_inode", mkfs: []string{"-O", "ea_inode"}, sizeMB: 128, o: ea, fix: true},
		{name: "htree-1k", mkfs: []string{"-b", "1024"}, sizeMB: 256, o: withLong, rehash: true,
			check: checkHtreeDepth("/long", 1)},
		{name: "htree-4k", sizeMB: 128, o: withLong, rehash: true, check: checkHtreeDepth("/long", 0)},
		{name: "htree-tea-unsigned-nocsum", mkfs: []string{"-O", "^metadata_csum"}, sizeMB: 128, o: withLong,
			tune: []string{"-E", "hash_alg=tea"}, debugfs: []string{"set_super_value flags 2"}, rehash: true},
		{name: "htree-legacy", sizeMB: 128, o: withLong, tune: []string{"-E", "hash_alg=legacy"}, rehash: true},
		{name: "casefold", mkfs: []string{"-O", "casefold"}, sizeMB: 128, o: cf,
			debugfs: []string{"set_inode_field /cf flags 0x40000000"}, rehash: true, check: checkCasefold},
		{name: "casefold-strict", mkfs: []string{"-O", "casefold", "-E", "encoding_flags=strict"}, sizeMB: 128, o: cf,
			debugfs: []string{"set_inode_field /cf flags 0x40000000"}, rehash: true, check: checkCasefold},
		{name: "timestamps-devices", sizeMB: 128, o: base, debugfs: []string{
			"set_inode_field /a.txt mtime 0x80000000",
			"set_inode_field /a.txt mtime_extra 0x5",
			"set_inode_field /tiny mtime 0xffffffff",
			"set_inode_field /tiny mtime_extra 0x0",
			"set_inode_field /empty mtime 0x7fffffff",
			"set_inode_field /empty mtime_extra 0xfffffffb",
			"mknod null c 1 3",
			"mknod sda b 8 0",
			"mknod bigdev c 300 1000",
		}, adjust: func(t *testing.T, img string, want tree) {
			want["a.txt"].mtime, want["a.txt"].nsec = 1<<31, 1                              // epoch bits 01, nsec 1
			want["tiny"].mtime, want["tiny"].nsec = -1, 0                                   // 1969
			want["empty"].mtime, want["empty"].nsec = 0x7fffffff+3<<32, 999999999           // 2446, max nsec
			want["null"] = &entry{typ: 'c', content: "1,3", xattrs: "-", size: 0, nsec: -1} // perms etc. from debugfs
			want["sda"] = &entry{typ: 'b', content: "8,0", xattrs: "-", size: 0, nsec: -1}
			want["bigdev"] = &entry{typ: 'c', content: "300,1000", xattrs: "-", size: 0, nsec: -1}
		}},
		{name: "journal-replay", sizeMB: 128, o: base, check: checkJournalReplay},
	}
}

func checkHtreeDepth(dir string, levels int) func(t *testing.T, walker, img string) {
	return func(t *testing.T, walker, img string) {
		out := run(t, "debugfs", "-R", "htree "+dir, img)
		want := fmt.Sprintf("Indirect levels: %d", levels)
		if !strings.Contains(out, want) {
			t.Errorf("%s isn't an htree with %d index levels:\n%s", dir, levels, tail(out[:min(len(out), 600)]))
		}
	}
}

func checkCasefold(t *testing.T, walker, img string) {
	for _, q := range []struct{ path, want string }{
		{"/cf/hello.TXT", "Hello.txt"},
		{"/cf/HELLO.TXT", "Hello.txt"},
		{"/cf/strasse", "STRASSE"},
		{"/cf/école", "ÉCOLE"},
		{"/cf/mixed_case_123", "Mixed_Case_123"},
	} {
		got := strings.TrimSpace(run(t, walker, img, "lookup", q.path))
		exact := strings.TrimSpace(run(t, walker, img, "lookup", "/cf/"+q.want))
		if got == "ENOENT" || got != exact {
			t.Errorf("casefolded lookup %s: %s, want %s (%s)", q.path, got, exact, q.want)
		}
	}
	// outside the casefolded directory lookups stay exact
	if got := strings.TrimSpace(run(t, walker, img, "lookup", "/A.TXT")); got != "ENOENT" {
		t.Errorf("lookup /A.TXT outside the casefolded directory: %s", got)
	}
}

// checkJournalReplay logs a transaction with debugfs that replaces a.txt's data block
// and the block of a.txt's inode (so its size changes); the core must replay it into
// memory (read-only) and show the new contents; e2fsck's replay must agree.
func checkJournalReplay(t *testing.T, walker, img string) {
	stat := run(t, "debugfs", "-R", "stat /a.txt", img)
	// "EXTENTS:\n(0):1234"
	i := strings.Index(stat, "(0):")
	if i < 0 {
		t.Fatalf("no extent in\n%s", stat)
	}
	blk := strings.Fields(stat[i+4:])[0]
	bs := strings.TrimSpace(run(t, "sh", "-c", "dumpe2fs -h "+img+" 2>/dev/null | sed -n 's/^Block size: *//p'"))
	n, _ := strconv.Atoi(bs)
	newData := bytes.Repeat([]byte("J"), n)
	dataFile := img + ".blk"
	if err := os.WriteFile(dataFile, newData, 0o644); err != nil {
		t.Fatal(err)
	}
	run(t, "debugfs", "-w", "-R", "jo", img) // make sure the journal opens
	run(t, "sh", "-c", fmt.Sprintf("printf 'jo\\njw -b %s %s\\njc\\n' | debugfs -w -f - %s", blk, dataFile, img))
	if !strings.Contains(run(t, "dumpe2fs", "-h", img), "needs_recovery") {
		t.Fatal("debugfs didn't leave a journal to recover")
	}
	got := run(t, walker, img, "cat", "/a.txt")
	if got != "JJJJJJ" { // a.txt is 6 bytes
		t.Errorf("a.txt after replay into memory: %q", got)
	}
	cp := img + ".fsck"
	run(t, "cp", "--sparse=always", img, cp)
	exec.Command("e2fsck", "-fy", cp).Run()
	if got := run(t, "debugfs", "-R", "cat /a.txt", cp); !strings.Contains(got, "JJJJJJ") {
		t.Errorf("e2fsck's replay gives %q", got)
	}
	// the image wasn't written: still needs recovery
	if !strings.Contains(run(t, "dumpe2fs", "-h", img), "needs_recovery") {
		t.Error("the read-only mount wrote the image")
	}
}

func TestImages(t *testing.T) {
	walker := e4walk(t)
	src := filepath.Join(t.TempDir(), "src")
	srcCF := filepath.Join(t.TempDir(), "srccf")
	srcLong := filepath.Join(t.TempDir(), "srclong")
	srcEA := filepath.Join(t.TempDir(), "srcea")
	made := map[string]bool{}
	for _, p := range profiles() {
		p := p
		t.Run(p.name, func(t *testing.T) {
			dir := src
			switch {
			case p.o.casefold:
				dir = srcCF
			case p.o.longNames > 0:
				dir = srcLong
			case p.o.bigXattr:
				dir = srcEA
			}
			if !made[dir] {
				makeSource(t, dir, p.o)
				made[dir] = true
			}
			want := expect(t, dir)
			img := filepath.Join(t.TempDir(), "fs.img")
			if err := os.Truncate(img, 0); err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			f, err := os.Create(img)
			if err != nil {
				t.Fatal(err)
			}
			f.Truncate(int64(p.sizeMB) << 20)
			f.Close()
			args := append([]string{"-F", "-q", "-L", "e4test"}, p.mkfs...)
			args = append(args, "-d", dir, img)
			run(t, "mkfs.ext4", args...)
			if p.fix {
				exec.Command("e2fsck", "-fy", img).Run()
			}
			if p.tune != nil {
				run(t, "tune2fs", append(p.tune, img)...)
			}
			for _, c := range p.debugfs {
				run(t, "debugfs", "-w", "-R", c, img)
			}
			if p.rehash {
				exec.Command("e2fsck", "-fyD", img).Run()
			}
			run(t, "e2fsck", "-fn", img)
			if p.adjust != nil {
				p.adjust(t, img, want)
			}
			wargs := []string{img, "walk"}
			if p.sector != 0 {
				wargs = []string{"-s", strconv.Itoa(p.sector), img, "walk"}
			}
			out, err := exec.Command(walker, wargs...).Output()
			if err != nil {
				msg := ""
				if ee, ok := err.(*exec.ExitError); ok {
					msg = string(ee.Stderr)
				}
				t.Fatalf("e4walk: %v\n%s", err, tail(msg))
			}
			got := parse(t, string(out))
			// entries the source can't predict exactly (made by debugfs)
			for _, special := range []string{"null", "sda", "bigdev"} {
				if w, ok := want[special]; ok {
					if g, ok := got[special]; ok {
						w.perm, w.uid, w.gid, w.mtime = g.perm, g.uid, g.gid, g.mtime
					}
				}
			}
			compare(t, want, got)
			if p.check != nil {
				p.check(t, walker, img)
			}
		})
	}
}

// TestCorrupted flips bytes in the metadata of images and walks them: the core may
// report errors but must not crash or trip the sanitizers.
func TestCorrupted(t *testing.T) {
	walker := e4walk(t)
	src := filepath.Join(t.TempDir(), "src")
	makeSource(t, src, opts{smallFiles: 300, noXattr: false})
	rounds := 60
	if s := os.Getenv("E4_FUZZ_ROUNDS"); s != "" {
		rounds, _ = strconv.Atoi(s)
	}
	for _, mk := range [][]string{nil, {"-O", "inline_data"}, {"-t", "ext2", "-b", "1024"}, {"-b", "1024", "-O", "^metadata_csum"}} {
		img := filepath.Join(t.TempDir(), "base.img")
		f, _ := os.Create(img)
		f.Truncate(64 << 20)
		f.Close()
		args := append([]string{"-F", "-q"}, mk...)
		run(t, "mkfs.ext4", append(args, "-d", src, img)...)
		exec.Command("e2fsck", "-fyD", img).Run()
		base, err := os.ReadFile(img)
		if err != nil {
			t.Fatal(err)
		}
		// metadata lives in the first few MiB and around the group starts; corrupt there
		r := rand.New(rand.NewSource(int64(len(mk))))
		for i := 0; i < rounds; i++ {
			b := append([]byte(nil), base...)
			for k := 0; k < 1+r.Intn(20); k++ {
				off := r.Intn(4 << 20)
				if r.Intn(3) == 0 {
					off = r.Intn(len(b))
				}
				b[off] ^= byte(1 + r.Intn(255))
			}
			bad := filepath.Join(t.TempDir(), "bad.img")
			if err := os.WriteFile(bad, b, 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(walker, bad, "fuzz")
			out, err := cmd.CombinedOutput()
			if err != nil {
				keep := filepath.Join(os.TempDir(), fmt.Sprintf("e4fuzz-%d-%d.img", len(mk), i))
				os.Rename(bad, keep)
				t.Fatalf("%v round %d (image kept as %s): %v\n%s", mk, i, keep, err, tail(string(out)))
			}
			os.Remove(bad)
		}
	}
}
