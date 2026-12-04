// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package ext4unit tests WinExt4's ext4 core on the host: the core is built for Linux
// with the sanitizers (host/e4walk.c) and reads images e2fsprogs made from a source
// tree, over a matrix of mkfs options; everything it reads must match the source.
package ext4unit

import (
	"bufio"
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
	"winvol.test/internal/ext4img"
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
		dir, err := os.MkdirTemp("", "e4walk-")
		if err != nil {
			toolErr = err
			return
		}
		toolPath = filepath.Join(dir, "e4walk")
		toolErr = ext4img.BuildWalker(repoRoot(), toolPath, true)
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

func crcOf(b []byte) string { return ext4img.CrcOf(b) }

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
			e.xattrs = ext4img.UserXattrs(p)
		}
		out[filepath.ToSlash(rel)] = e
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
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

func userOnly(x string) string { return ext4img.UserOnly(x) }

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

// per-profile expectation adjustments and extra checks
var adjusts = map[string]func(t *testing.T, img string, want tree){
	"timestamps-devices": func(t *testing.T, img string, want tree) {
		want["a.txt"].mtime, want["a.txt"].nsec = 1<<31, 1                              // epoch bits 01, nsec 1
		want["tiny"].mtime, want["tiny"].nsec = -1, 0                                   // 1969
		want["empty"].mtime, want["empty"].nsec = 0x7fffffff+3<<32, 999999999           // 2446, max nsec
		want["null"] = &entry{typ: 'c', content: "1,3", xattrs: "-", size: 0, nsec: -1} // perms etc. from debugfs
		want["sda"] = &entry{typ: 'b', content: "8,0", xattrs: "-", size: 0, nsec: -1}
		want["bigdev"] = &entry{typ: 'c', content: "300,1000", xattrs: "-", size: 0, nsec: -1}
	},
}

var checks = map[string]func(t *testing.T, walker, img string){
	"default":         checkNotData,
	"htree-1k":        checkHtreeDepth("/long", 1),
	"htree-4k":        checkHtreeDepth("/long", 0),
	"casefold":        checkCasefold,
	"casefold-strict": checkCasefold,
	"journal-replay":  checkJournalReplay,
}

// checkNotData reads fast symlinks, FIFOs and devices as file data: the core must refuse
// (their i_block holds a target or a device number, not a block map) without reporting
// corruption.
func checkNotData(t *testing.T, walker, img string) {
	for _, p := range []string{"/short", "/fifo"} {
		out, err := exec.Command(walker, img, "cat", p).CombinedOutput()
		if err == nil && p == "/short" { // a FIFO has no data: size 0 reads nothing
			t.Errorf("reading %s as data succeeded: %q", p, out)
		}
		if strings.Contains(string(out), "corrupt") {
			t.Errorf("reading %s as data reports corruption:\n%s", p, out)
		}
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
	if err := ext4img.DirtyJournal(img); err != nil {
		t.Fatal(err)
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
	srcs := map[string]string{}
	srcRoot := t.TempDir()
	for _, p := range ext4img.Profiles() {
		p := p
		t.Run(p.Name, func(t *testing.T) {
			dir, ok := srcs[p.SourceKey()]
			if !ok {
				dir = filepath.Join(srcRoot, p.SourceKey())
				if err := ext4img.MakeSource(dir, p.O); err != nil {
					t.Fatal(err)
				}
				srcs[p.SourceKey()] = dir
			}
			want := expect(t, dir)
			img := filepath.Join(t.TempDir(), "fs.img")
			if err := ext4img.Build(p, dir, img); err != nil {
				t.Fatal(err)
			}
			if adjust := adjusts[p.Name]; adjust != nil {
				adjust(t, img, want)
			}
			wargs := []string{img, "walk"}
			if p.Sector != 0 {
				wargs = []string{"-s", strconv.Itoa(p.Sector), img, "walk"}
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
			if check := checks[p.Name]; check != nil {
				check(t, walker, img)
			}
		})
	}
}

// TestCorrupted flips bytes in the metadata of images and walks them: the core may
// report errors but must not crash or trip the sanitizers.
func TestCorrupted(t *testing.T) {
	walker := e4walk(t)
	src := filepath.Join(t.TempDir(), "src")
	if err := ext4img.MakeSource(src, ext4img.Opts{SmallFiles: 300}); err != nil {
		t.Fatal(err)
	}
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
