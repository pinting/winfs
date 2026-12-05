// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package ext4unit

// Power cuts: a random script runs on a journalled image until a random write, where the
// host device (os_host.c) cuts the power and keeps a random subset of the writes still in
// its simulated volatile cache. Then:
//   - the core's read-only mount (journal replayed in memory) and its read-write mount
//     (journal replayed, orphans finished) must show the same tree, and e2fsck -fn must
//     find nothing after the read-write mount;
//   - e2fsck's own replay of a copy must give the same tree: Linux reads our journal;
//   - the metadata (names, types, modes, owners, links, sizes, symlinks, devices) must
//     be the model's after some operation between the last explicit commit and the one
//     the cut interrupted: transactions are atomic and nothing committed is lost.

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"winvol.test/internal/ext4img"
)

// clone copies the model, keeping hard links shared
func (m *model) clone(r *rand.Rand) *model {
	seen := map[*mnode]*mnode{}
	var cp func(n *mnode) *mnode
	cp = func(n *mnode) *mnode {
		if c, ok := seen[n]; ok {
			return c
		}
		c := *n
		seen[n] = &c
		c.data = append([]byte(nil), n.data...)
		c.xattrs = map[string][]byte{}
		for k, v := range n.xattrs {
			c.xattrs[k] = append([]byte(nil), v...)
		}
		if n.children != nil {
			c.children = map[string]*mnode{}
			for k, v := range n.children {
				c.children[k] = cp(v)
			}
		}
		return &c
	}
	nm := *m
	nm.root = cp(m.root)
	nm.r = r
	nm.held = map[string]*mnode{}
	for k, v := range m.held {
		nm.held[k] = cp(v)
	}
	return &nm
}

// metaOf is what a power cut must keep exactly: everything but file contents, times and
// xattrs (xattr outcomes are settled after a run)
func metaOf(e *ext4img.Entry) string {
	switch e.Typ {
	case 'd':
		return fmt.Sprintf("d %o %d:%d %d", e.Perm, e.UID, e.GID, e.Links)
	case 'f':
		return fmt.Sprintf("f %o %d:%d %d %d", e.Perm, e.UID, e.GID, e.Links, e.Size)
	}
	return fmt.Sprintf("%c %o %d:%d %d %s", e.Typ, e.Perm, e.UID, e.GID, e.Links, e.Content)
}

func (m *model) metaSnapshot() map[string]string {
	out := map[string]string{}
	for p, e := range m.manifest() {
		if e != nil {
			out[p] = metaOf(e)
		}
	}
	return out
}

func diffMeta(want, got map[string]string) []string {
	var d []string
	for p, w := range want {
		if g, ok := got[p]; !ok {
			d = append(d, "missing "+p)
		} else if g != w {
			d = append(d, fmt.Sprintf("%s: got %q want %q", p, g, w))
		}
	}
	for p := range got {
		if _, ok := want[p]; !ok {
			d = append(d, "unexpected "+p)
		}
	}
	sort.Strings(d)
	return d
}

func walkerRun(walker string, env []string, args ...string) (stdout, stderr string, code int) {
	cmd := exec.Command(walker, args...)
	cmd.Env = append(os.Environ(), env...)
	var so, se strings.Builder
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code = 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		code = -1
	}
	return so.String(), se.String(), code
}

func treesEqual(t *testing.T, what string, a, b ext4img.Tree, ignoreDirSize bool) {
	t.Helper()
	bad := 0
	for p, x := range a {
		y := b[p]
		if y == nil {
			bad++
			if bad < 10 {
				t.Errorf("%s: %s only in the first", what, p)
			}
			continue
		}
		xx, yy := *x, *y
		if xx.Typ == 'd' && ignoreDirSize {
			xx.Size, yy.Size = 0, 0 // e2fsck -y indexes unindexed multi-block directories (pass 3A)
		}
		if xx != yy {
			bad++
			if bad < 10 {
				t.Errorf("%s: %s differs:\n %+v\n %+v", what, p, *x, *y)
			}
		}
	}
	for p := range b {
		if a[p] == nil {
			bad++
			if bad < 10 {
				t.Errorf("%s: %s only in the second", what, p)
			}
		}
	}
}

var writesRe = regexp.MustCompile(`(?m)^writes (\d+)$`)

func TestCrash(t *testing.T) {
	walker := e4walk(t)
	names := map[string]bool{"default": true, "1k": true, "ext3": true, "bigalloc": true, "inline_data": true,
		"meta_bg": true, "htree-4k": true, "casefold": true, "ea_inode": true, "32bit-nocsum": true, "inode128": true, "quota": true, "quota-ea": true}
	rounds := 12
	if v, err := strconv.Atoi(os.Getenv("CRASH_TEST_ROUNDS")); err == nil && v > 0 {
		rounds = v
	}
	srcRoot := t.TempDir()
	srcs := map[string]string{}
	var profiles []ext4img.Profile
	for _, p := range ext4img.Profiles() {
		if !names[p.Name] {
			continue
		}
		profiles = append(profiles, p)
		if _, ok := srcs[p.SourceKey()]; !ok {
			dir := filepath.Join(srcRoot, p.SourceKey())
			if err := ext4img.MakeSource(dir, p.O); err != nil {
				t.Fatal(err)
			}
			srcs[p.SourceKey()] = dir
		}
	}
	empty := filepath.Join(srcRoot, "empty.txt")
	os.WriteFile(empty, nil, 0644)
	for i, p := range profiles {
		i, p := i, p
		t.Run(p.Name, func(t *testing.T) {
			t.Parallel()
			work := t.TempDir()
			if keep := os.Getenv("WRITE_TEST_KEEP"); keep != "" {
				work = filepath.Join(keep, "crash-"+p.Name)
				os.RemoveAll(work)
				os.MkdirAll(work, 0755)
			}
			base := filepath.Join(work, "base.img")
			if err := ext4img.Build(p, srcs[p.SourceKey()], base); err != nil {
				t.Fatal(err)
			}
			orig := walkImage(t, walker, 0, base)
			bs := 4096
			for k, a := range p.Mkfs {
				if a == "-b" {
					bs, _ = strconv.Atoi(p.Mkfs[k+1])
				}
			}
			seed := int64(5000 + i)
			if v, err := strconv.ParseInt(os.Getenv("WRITE_TEST_SEED"), 10, 64); err == nil {
				seed += v * 7919
			}
			r := rand.New(rand.NewSource(seed))
			m := &model{root: newDir(0755), r: r, bs: bs, maxData: int64(p.SizeMB) << 20 / 4,
				held: map[string]*mnode{}, nameMax: 255, xattrs: true, slowLnk: bs - 1, devices: true}
			if m.slowLnk > 3000 {
				m.slowLnk = 3000
			}
			feat, _ := exec.Command("dumpe2fs", "-h", base).CombinedOutput()
			m.extents = strings.Contains(string(feat), " extent")
			m.nsec = !regexp.MustCompile(`Inode size:\s+128\n`).Match(feat)
			m.project = strings.Contains(string(feat), " project")
			m.root.foreign = true
			for path, e := range orig {
				if e.Typ != 'd' || strings.Count(path, "/") > 1 {
					continue
				}
				d := m.root
				for _, part := range strings.Split(path, "/") {
					c := d.children[part]
					if c == nil {
						c = newDir(e.Perm)
						c.foreign = true
						d.children[part] = c
					}
					d = c
				}
			}
			m.root.children["w"] = newDir(0755)

			// a first batch without a cut fills the tree; its tries settle the model
			sc := []string{"mkdir w 755"}
			var tries []tryOp
			for len(sc) < 200 {
				m.gen(&sc, &tries, "w")
			}
			for path := range m.held {
				sc = append(sc, "release "+path)
			}
			m.held = map[string]*mnode{}
			sfile := filepath.Join(work, "fill.txt")
			os.WriteFile(sfile, []byte(strings.Join(sc, "\n")+"\n"), 0644)
			out, se, code := walkerRun(walker, nil, "-w", base, "run", sfile)
			if code != 0 {
				t.Fatalf("fill: exit %d\n%s", code, tail(se))
			}
			settle(t, sc, tries, out)
			fsck(t, base, "the fill batch")

			for round := 0; round < rounds; round++ {
				rm := m.clone(rand.New(rand.NewSource(seed*1000 + int64(round))))
				// the script, with the model's metadata after each of its entries
				sc := []string{}
				var tries []tryOp
				snaps := []map[string]string{rm.metaSnapshot()}
				// between the entries of one operation (create + mksym, hold + unlink) the
				// state may be in between: those snapshots name the paths that may differ
				// from the operation's result
				loose := map[int]string{}
				for len(sc) < 150 {
					before := len(sc)
					rm.gen(&sc, &tries, "w")
					for j := before + 1; j < len(sc); j++ {
						snaps = append(snaps, snaps[len(snaps)-1])
						loose[len(snaps)-1] = strings.Join(sc[before:], "\n")
					}
					if len(sc) > before {
						snaps = append(snaps, rm.metaSnapshot())
					}
					if rm.r.Intn(25) == 0 {
						sc = append(sc, "commit")
						snaps = append(snaps, snaps[len(snaps)-1])
					}
				}
				for path := range rm.held {
					sc = append(sc, "release "+path)
					snaps = append(snaps, snaps[len(snaps)-1])
				}
				sfile := filepath.Join(work, fmt.Sprintf("round%d.txt", round))
				os.WriteFile(sfile, []byte(strings.Join(sc, "\n")+"\n"), 0644)
				lineOf := map[int]int{} // entry (1-based) -> its last line
				ln := 0
				for k, s := range sc {
					ln += strings.Count(s, "\n") + 1
					lineOf[k+1] = ln
				}

				// how many writes the whole run makes
				img := filepath.Join(work, fmt.Sprintf("round%d.img", round))
				copyFile(base, img)
				_, se, code := walkerRun(walker, []string{"E4_REPORT_WRITES=1"}, "-w", img, "run", sfile)
				wm := writesRe.FindStringSubmatch(se)
				if code != 0 || wm == nil {
					t.Fatalf("round %d: the uncut run: exit %d\n%s", round, code, tail(se))
				}
				total, _ := strconv.Atoi(wm[1])
				cut := 1 + rand.New(rand.NewSource(seed+int64(round))).Intn(total)

				copyFile(base, img)
				out, se, code = walkerRun(walker, []string{"E4_TRACE_LINES=1", fmt.Sprintf("E4_CRASH_AFTER_WRITES=%d", cut),
					fmt.Sprintf("E4_CRASH_SEED=%d", round+1)}, "-w", img, "run", sfile)
				if code != 99 {
					t.Fatalf("round %d: cut at write %d of %d: exit %d, want the cut (99)\n%s", round, cut, total, code, tail(se))
				}
				lastLine := 0
				for _, l := range strings.Split(out, "\n") {
					if strings.HasPrefix(l, "@ ") {
						lastLine, _ = strconv.Atoi(l[2:])
					}
				}
				done := 0 // entries fully done
				for k := 1; k <= len(sc); k++ {
					if lineOf[k] <= lastLine {
						done = k
					}
				}
				lo := 0
				for k := 1; k <= done; k++ {
					if sc[k-1] == "commit" {
						lo = k
					}
				}
				hi := done + 1
				if hi > len(sc) {
					hi = len(sc)
				}
				what := fmt.Sprintf("round %d (cut at write %d of %d, after entry %d of %d; %s)", round, cut, total, done,
					len(sc), sfile)

				linux := filepath.Join(work, fmt.Sprintf("round%d-linux.img", round))
				copyFile(img, linux)
				ro := walkImage(t, walker, 0, img)
				if _, se, code := walkerRun(walker, nil, "-w", img, "run", empty); code != 0 {
					t.Fatalf("%s: the read-write mount after the cut: exit %d\n%s", what, code, tail(se))
				}
				fsck(t, img, what+", replayed by the core")
				rw := walkImage(t, walker, 0, img)
				treesEqual(t, what+": read-only vs read-write mount", ro, rw, false)

				if out, err := exec.Command("e2fsck", "-fy", linux).CombinedOutput(); err != nil {
					if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() > 1 {
						t.Fatalf("%s: e2fsck -fy: %v\n%s", what, err, tail(string(out)))
					}
				}
				fsck(t, linux, what+", replayed by e2fsck")
				treesEqual(t, what+": the core's replay vs e2fsck's", rw, walkImage(t, walker, 0, linux), true)

				got := map[string]string{}
				for path, e := range rw {
					if _, ok := orig[path]; !ok {
						got[path] = metaOf(e)
					}
				}
				var best []string
				match := false
				for k := hi; k >= lo; k-- {
					d := diffMeta(snaps[k], got)
					if text, ok := loose[k]; ok && len(d) > 0 {
						// the operation's result, but its own paths may still differ
						var rest []string
						for _, x := range diffMeta(snaps[k+1], got) {
							path := strings.TrimPrefix(strings.TrimPrefix(x, "missing "), "unexpected ")
							if i := strings.Index(path, ": got "); i >= 0 {
								path = path[:i]
							}
							if !strings.Contains(text, path) {
								rest = append(rest, x)
							}
						}
						d = rest
					}
					if len(d) == 0 {
						match = true
						break
					}
					if best == nil || len(d) < len(best) {
						best = d
					}
				}
				if !match {
					if len(best) > 15 {
						best = best[:15]
					}
					t.Errorf("%s: the metadata is no model state after entries %d..%d; closest:\n  %s", what, lo, hi,
						strings.Join(best, "\n  "))
				}
				for path, o := range orig {
					g := rw[path]
					if g == nil || g.Typ != o.Typ || (o.Typ != 'd' && (g.Content != o.Content || g.Size != o.Size)) {
						t.Errorf("%s: original %s changed", what, path)
					}
				}
				if t.Failed() {
					t.FailNow()
				}
				if os.Getenv("WRITE_TEST_KEEP") == "" {
					os.Remove(img)
					os.Remove(linux)
				}
			}
		})
	}
}

// settle applies try outcomes from a run's output to the model
func settle(t *testing.T, sc []string, tries []tryOp, out string) {
	t.Helper()
	results := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "try" {
			n, _ := strconv.Atoi(f[1])
			results[n] = f[2] == "OK"
		}
	}
	lineOf := map[int]int{}
	ln := 0
	for k, s := range sc {
		ln += strings.Count(s, "\n") + 1
		lineOf[k+1] = ln
	}
	for _, tr := range tries {
		ok, seen := results[lineOf[tr.line]]
		if !seen {
			t.Fatalf("no result for try line %d", lineOf[tr.line])
		}
		tr.apply(ok)
	}
}
