// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package ext4unit

// Writing: random operation scripts run by the core (e4walk -w ... run) against an
// in-memory model, in batches over the image matrix. After every batch e2fsck -fn must
// find nothing, the core's walk must match the model and leave the image's original
// files alone, and at the end Linux's own reader (debugfs rdump) must see the same
// contents.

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

// pat is e4walk's write pattern: byte o of a write with seed s.
func pat(seed uint32, o uint64) byte {
	v := uint32(o>>2)*2654435761 ^ seed*40503
	return byte(v >> (8 * (o & 3)))
}

type mnode struct {
	typ          byte // f d l c b p s
	perm         uint32
	uid, gid     uint32
	data         []byte
	target       string
	major, minor int
	xattrs       map[string][]byte
	children     map[string]*mnode
	mtime        int64 // set by utime (0: not compared)
	mnsec        int64
	names        int  // non-directories: their names
	foreign      bool // a directory of the original image: only our entries are modelled
}

type model struct {
	root    *mnode
	r       *rand.Rand
	bs      int
	maxData int64
	used    int64
	held    map[string]*mnode
	nameMax int
	xattrs  bool
	slowLnk int // longest symlink target
	devices bool
	extents bool
	nsec    bool // inodes keep nanoseconds (more than 128 bytes)
	project bool
}

func newDir(perm uint32) *mnode {
	return &mnode{typ: 'd', perm: perm, uid: 1000, gid: 1000, children: map[string]*mnode{}, xattrs: map[string][]byte{}}
}

// the model's paths of a kind, sorted for determinism
func (m *model) paths(filter func(*mnode) bool) []string {
	var out []string
	var walk func(n *mnode, p string)
	walk = func(n *mnode, p string) {
		for name, c := range n.children {
			cp := name
			if p != "" {
				cp = p + "/" + name
			}
			if filter(c) {
				out = append(out, cp)
			}
			if c.typ == 'd' {
				walk(c, cp)
			}
		}
	}
	walk(m.root, "")
	sort.Strings(out)
	return out
}

func (m *model) lookup(p string) (*mnode, *mnode, string) {
	dir := m.root
	parts := strings.Split(p, "/")
	for _, part := range parts[:len(parts)-1] {
		c := dir.children[part]
		if c == nil || c.typ != 'd' {
			return nil, nil, ""
		}
		dir = c
	}
	last := parts[len(parts)-1]
	return dir, dir.children[last], last
}

func (m *model) pick(filter func(*mnode) bool) string {
	ps := m.paths(filter)
	if len(ps) == 0 {
		return ""
	}
	return ps[m.r.Intn(len(ps))]
}

var nameAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789-_.~ "

func (m *model) newName(dir *mnode) string {
	for {
		var n int
		switch k := m.r.Intn(20); {
		case k == 0:
			n = m.nameMax // the longest name
		case k < 3:
			n = 100 + m.r.Intn(m.nameMax-100)
		default:
			n = 1 + m.r.Intn(12)
		}
		b := make([]byte, n)
		for i := range b {
			b[i] = nameAlphabet[m.r.Intn(len(nameAlphabet)-1)] // no spaces: scripts split on them
		}
		name := string(b)
		if name == "." || name == ".." || dir.children[name] != nil {
			continue
		}
		return name
	}
}

func join(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

func dirs(n *mnode) bool  { return n.typ == 'd' }
func files(n *mnode) bool { return n.typ == 'f' }
func anyNode(n *mnode) bool { return true }

func isBelow(m *model, anc, p string) bool { return p == anc || strings.HasPrefix(p, anc+"/") }

// gen appends one random operation to the script, updating the model when its outcome is
// certain (try lines are settled in settle)
type tryOp struct {
	line  int
	apply func(ok bool)
}

func (m *model) gen(sc *[]string, tries *[]tryOp, base string) {
	add := func(s string) { *sc = append(*sc, s) }
	addTry := func(s string, f func(bool)) {
		*sc = append(*sc, "try "+s)
		*tries = append(*tries, tryOp{len(*sc), f})
	}
	dirOf := func() (string, *mnode) {
		p := m.pick(func(n *mnode) bool { return n.typ == 'd' })
		if p == "" || m.r.Intn(4) == 0 {
			p = base
		}
		_, d, _ := m.lookup(p)
		if d == nil {
			d = m.root
			p = ""
		}
		return p, d
	}
	switch k := m.r.Intn(100); {
	case k < 10: // mkdir
		p, d := dirOf()
		name := m.newName(d)
		add(fmt.Sprintf("mkdir %s 755", join(p, name)))
		d.children[name] = newDir(0755)
	case k < 22: // create
		p, d := dirOf()
		name := m.newName(d)
		add(fmt.Sprintf("create %s 644", join(p, name)))
		d.children[name] = &mnode{typ: 'f', perm: 0644, uid: 1000, gid: 1000, xattrs: map[string][]byte{}, names: 1}
	case k < 40: // write
		p := m.pick(files)
		if p == "" {
			return
		}
		_, f, _ := m.lookup(p)
		size := int64(len(f.data))
		var off, n int64
		switch m.r.Intn(6) {
		case 0, 1:
			off = size // append
		case 2:
			if size > 0 {
				off = m.r.Int63n(size) // overwrite
			}
		case 3:
			off = size + int64(m.r.Intn(4*m.bs)) + 1 // a hole
		case 4:
			off = int64(m.r.Intn(64)) * int64(m.bs) // block aligned
		default:
			off = int64(m.r.Intn(1 << 20))
		}
		switch m.r.Intn(8) {
		case 0:
			n = int64(m.r.Intn(3 << 20))
		case 1, 2:
			n = int64(m.bs) * int64(1+m.r.Intn(16))
		default:
			n = int64(1 + m.r.Intn(9000))
		}
		if m.used+n+off-size > m.maxData {
			return
		}
		seed := m.r.Uint32() & 0xffffff
		add(fmt.Sprintf("write %s %d %d %d", p, off, n, seed))
		if int64(len(f.data)) < off+n {
			m.used += off + n - int64(len(f.data))
			f.data = append(f.data, make([]byte, off+n-int64(len(f.data)))...)
		}
		for i := int64(0); i < n; i++ {
			f.data[off+i] = pat(seed, uint64(off+i))
		}
	case k < 46: // truncate
		p := m.pick(files)
		if p == "" {
			return
		}
		_, f, _ := m.lookup(p)
		size := int64(len(f.data))
		var ns int64
		switch m.r.Intn(4) {
		case 0:
			ns = 0
		case 1:
			if size > 0 {
				ns = m.r.Int63n(size)
			}
		default:
			ns = size + int64(m.r.Intn(1<<20))
		}
		if m.used+ns-size > m.maxData {
			return
		}
		add(fmt.Sprintf("trunc %s %d", p, ns))
		f.mtime = 0 // truncation sets it
		if ns < size {
			f.data = f.data[:ns]
		} else {
			f.data = append(f.data, make([]byte, ns-size)...)
		}
		m.used += ns - size
	case k < 50: // fallocate: allocate, keep size, punch, zero
		p := m.pick(files)
		if p == "" {
			return
		}
		_, f, _ := m.lookup(p)
		size := int64(len(f.data))
		off := int64(m.r.Intn(int(size)+4*m.bs+1))
		n := int64(1 + m.r.Intn(64*m.bs))
		modes := []int{0, 1, 2, 4, 5}
		mode := modes[m.r.Intn(len(modes))]
		if mode&1 == 0 && m.used+off+n-size > m.maxData {
			return
		}
		if !m.extents {
			mode = 2 // block-mapped files only punch holes
		}
		add(fmt.Sprintf("falloc %s %d %d %d", p, off, n, mode))
		end := off + n
		if mode&2 != 0 || mode&4 != 0 {
			for i := off; i < end && i < size; i++ {
				f.data[i] = 0
			}
		}
		if mode&2 == 0 && mode&1 == 0 && end > size {
			f.data = append(f.data, make([]byte, end-size)...)
			m.used += end - size
		}
	case k < 54: // symlink
		p, d := dirOf()
		name := m.newName(d)
		tl := 1 + m.r.Intn(80)
		if m.r.Intn(4) == 0 {
			tl = 1 + m.r.Intn(m.slowLnk)
		}
		b := make([]byte, tl)
		for i := range b {
			b[i] = "abcdefghij/._"[m.r.Intn(13)]
		}
		add(fmt.Sprintf("symlink %s %s", join(p, name), b))
		d.children[name] = &mnode{typ: 'l', perm: 0777, uid: 1000, gid: 1000, target: string(b), xattrs: map[string][]byte{}, names: 1}
	case k < 55: // an empty file becomes a symlink (Windows' mklink)
		p, d := dirOf()
		name := m.newName(d)
		tl := 1 + m.r.Intn(80)
		if m.r.Intn(4) == 0 {
			tl = 1 + m.r.Intn(m.slowLnk)
		}
		b := make([]byte, tl)
		for i := range b {
			b[i] = "klmnop/._"[m.r.Intn(9)]
		}
		add(fmt.Sprintf("create %s 644", join(p, name)))
		if m.r.Intn(3) == 0 && m.extents {
			add(fmt.Sprintf("falloc %s 0 %d 1", join(p, name), 1+m.r.Intn(5*m.bs)))
		}
		add(fmt.Sprintf("mksym %s %s", join(p, name), b))
		d.children[name] = &mnode{typ: 'l', perm: 0777, uid: 1000, gid: 1000, target: string(b), xattrs: map[string][]byte{}, names: 1}
	case k < 56: // device nodes
		if !m.devices {
			return
		}
		p, d := dirOf()
		name := m.newName(d)
		t := "cbps"[m.r.Intn(4)]
		maj, min := m.r.Intn(4096), m.r.Intn(1<<20)
		if t == 'p' || t == 's' {
			maj, min = 0, 0
		}
		add(fmt.Sprintf("mknod %s %c %d %d", join(p, name), t, maj, min))
		d.children[name] = &mnode{typ: t, perm: 0644, uid: 1000, gid: 1000, major: maj, minor: min, xattrs: map[string][]byte{}, names: 1}
	case k < 61: // link
		src := m.pick(func(n *mnode) bool { return n.typ != 'd' })
		if src == "" {
			return
		}
		_, n, _ := m.lookup(src)
		p, d := dirOf()
		name := m.newName(d)
		add(fmt.Sprintf("link %s %s", src, join(p, name)))
		d.children[name] = n
		n.names++
	case k < 69: // unlink (files, empty directories), sometimes while held open
		p := m.pick(func(n *mnode) bool { return n.typ != 'd' || len(n.children) == 0 })
		if p == "" || p == base {
			return
		}
		dir, n, name := m.lookup(p)
		if n.typ == 'd' && n.foreign {
			return
		}
		if n.typ == 'f' && m.r.Intn(4) == 0 && len(m.held) < 32 {
			add("hold " + p)
			m.held[p] = n
		}
		add("unlink " + p)
		delete(dir.children, name)
		if n.typ != 'd' {
			n.names--
			if n.names == 0 && !m.isHeld(n) {
				m.used -= int64(len(n.data))
			}
		}
	case k < 78: // rename, sometimes over an existing entry
		src := m.pick(func(n *mnode) bool { return !n.foreign })
		if src == "" || src == base {
			return
		}
		sdir, sn, sname := m.lookup(src)
		p, d := dirOf()
		if sn.typ == 'd' && isBelow(m, src, p) {
			add(fmt.Sprintf("expect INVAL\nrename %s %s", src, join(p, "x")))
			return
		}
		name := m.newName(d)
		var victim *mnode
		if m.r.Intn(3) == 0 && len(d.children) > 0 {
			// over an existing name of the same kind
			var cands []string
			for cn, c := range d.children {
				if c == sn || c.foreign || (c.typ == 'd') != (sn.typ == 'd') || (c.typ == 'd' && len(c.children) > 0) {
					continue
				}
				cands = append(cands, cn)
			}
			sort.Strings(cands)
			if len(cands) > 0 {
				name = cands[m.r.Intn(len(cands))]
				victim = d.children[name]
			}
		}
		if victim != nil && victim.typ != 'd' && sn.typ != 'd' && sdir == d && sname == name {
			return
		}
		add(fmt.Sprintf("rename %s %s", src, join(p, name)))
		if victim != nil && victim == sn {
			return // two names of one inode: nothing happens
		}
		delete(sdir.children, sname)
		if victim != nil && victim.typ != 'd' {
			victim.names--
			if victim.names == 0 && !m.isHeld(victim) {
				m.used -= int64(len(victim.data))
			}
		}
		d.children[name] = sn
	case k < 86: // xattrs: outcomes depend on the room left, so they are tries
		if !m.xattrs {
			return
		}
		p := m.pick(func(n *mnode) bool { return n.typ == 'f' || n.typ == 'd' })
		if p == "" {
			return
		}
		_, n, _ := m.lookup(p)
		if n.foreign {
			return
		}
		names := []string{"user.a", "user.bb", "user.ccc", "user." + strings.Repeat("n", 200), "trusted.t", "security.s"}
		name := names[m.r.Intn(len(names))]
		if m.r.Intn(4) == 0 {
			addTry(fmt.Sprintf("rmxattr %s %s", p, name), func(ok bool) {
				if ok {
					delete(n.xattrs, name)
				}
			})
			return
		}
		var size int
		switch m.r.Intn(5) {
		case 0:
			size = 0
		case 1, 2:
			size = 1 + m.r.Intn(60)
		case 3:
			size = 100 + m.r.Intn(400)
		default:
			size = 1000 + m.r.Intn(6000)
		}
		seed := m.r.Uint32() & 0xffff
		addTry(fmt.Sprintf("setxattr %s %s %d %d", p, name, size, seed), func(ok bool) {
			if ok {
				v := make([]byte, size)
				for i := range v {
					v[i] = pat(seed, uint64(i))
				}
				n.xattrs[name] = v
			}
		})
	case k < 92: // attributes
		p := m.pick(func(n *mnode) bool { return !n.foreign && n.typ != 'l' && n.typ != 'd' })
		if p == "" {
			return
		}
		_, n, _ := m.lookup(p)
		k := m.r.Intn(4)
		if k == 3 && !m.project {
			k = 1
		}
		switch k {
		case 3: // project ids only move quota usage: no model state
			addTry(fmt.Sprintf("chproj %s %d", p, m.r.Intn(5)), func(bool) {})
		case 0:
			perm := uint32(m.r.Intn(07777 + 1))
			add(fmt.Sprintf("chmod %s %o", p, perm))
			n.perm = perm
		case 1:
			uid, gid := uint32(m.r.Intn(1<<20)), uint32(m.r.Intn(70000))
			add(fmt.Sprintf("chown %s %d %d", p, uid, gid))
			n.uid, n.gid = uid, gid
		default:
			sec, nsec := int64(m.r.Intn(1<<31)), int64(m.r.Intn(1e9))
			add(fmt.Sprintf("utime %s %d %d", p, sec, nsec))
			n.mtime, n.mnsec = sec, nsec
			if !m.nsec {
				n.mnsec = 0
			}
		}
	case k < 95: // release a held file
		for p, n := range m.held {
			add("release " + p)
			delete(m.held, p)
			if n.names == 0 && !m.isHeld(n) {
				m.used -= int64(len(n.data))
			}
			break
		}
	case k < 97:
		add("commit")
	default: // errors the model knows
		p := m.pick(anyNode)
		if p == "" {
			return
		}
		switch m.r.Intn(4) {
		case 0:
			add("expect EXIST\nmkdir " + p + " 755")
		case 1:
			add("expect NOENT\nunlink " + join(base, "no-such-name"))
		case 2:
			_, n, _ := m.lookup(p)
			if n.typ == 'd' && len(n.children) > 0 && !n.foreign {
				add("expect NOTEMPTY\nunlink " + p)
			}
		default:
			dp, _ := dirOf()
			add("expect NAMETOOLONG\ncreate " + join(dp, strings.Repeat("z", 256)) + " 644")
		}
	}
}

func (m *model) isHeld(n *mnode) bool {
	for _, h := range m.held {
		if h == n {
			return true
		}
	}
	return false
}

// the model as manifest entries (directories: no size)
func (m *model) manifest() map[string]*ext4img.Entry {
	out := map[string]*ext4img.Entry{}
	var walk func(n *mnode, p string)
	walk = func(n *mnode, p string) {
		for name, c := range n.children {
			cp := join(p, name)
			e := &ext4img.Entry{Typ: c.typ, Perm: c.perm, UID: c.uid, GID: c.gid, Mtime: c.mtime, Nsec: c.mnsec}
			switch c.typ {
			case 'f':
				e.Size = int64(len(c.data))
				e.Content = crcOf(c.data)
				e.Links = uint32(c.names)
			case 'l':
				e.Size = int64(len(c.target))
				e.Content = "->" + c.target
				e.Links = uint32(c.names)
			case 'c', 'b':
				e.Content = fmt.Sprintf("%d,%d", c.major, c.minor)
				e.Links = uint32(c.names)
			case 'd':
				sub := 0
				for _, cc := range c.children {
					if cc.typ == 'd' {
						sub++
					}
				}
				e.Links = uint32(2 + sub)
				e.Size = -1
			default:
				e.Content = "-"
				e.Links = uint32(c.names)
			}
			var xs []string
			for k, v := range c.xattrs {
				if strings.HasPrefix(k, "user.") {
					xs = append(xs, fmt.Sprintf("%s=%d:%s", k, len(v), crcOf(v)))
				}
			}
			sort.Strings(xs)
			e.Xattrs = "-"
			if len(xs) > 0 {
				e.Xattrs = strings.Join(xs, ";")
			}
			if c.foreign {
				e = nil
			}
			out[cp] = e
			if c.typ == 'd' {
				walk(c, cp)
			}
		}
	}
	walk(m.root, "")
	return out
}

type writeProfile struct {
	ext4img.Profile
	batches, ops int
}

func walkImage(t *testing.T, walker string, sector int, img string) ext4img.Tree {
	t.Helper()
	args := []string{img, "walk"}
	if sector != 0 {
		args = []string{"-s", strconv.Itoa(sector), img, "walk"}
	}
	out, err := exec.Command(walker, args...).Output()
	if err != nil {
		msg := ""
		if ee, ok := err.(*exec.ExitError); ok {
			msg = string(ee.Stderr)
		}
		t.Fatalf("e4walk walk: %v\n%s", err, tail(msg))
	}
	tr, err := ext4img.Parse(string(out))
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func fsck(t *testing.T, img, when string) {
	t.Helper()
	out, err := exec.Command("e2fsck", "-fn", img).CombinedOutput()
	if err != nil {
		t.Fatalf("e2fsck -fn after %s: %v\n%s", when, err, tail(string(out)))
	}
}

// checks the walk against the model (paths it knows) and the original image (the rest)
func checkTree(t *testing.T, got, orig ext4img.Tree, want map[string]*ext4img.Entry) {
	t.Helper()
	bad := 0
	report := func(f string, a ...interface{}) {
		bad++
		if bad <= 20 {
			t.Errorf(f, a...)
		}
	}
	for p, w := range want {
		g := got[p]
		if g == nil {
			report("%s: missing", p)
			continue
		}
		if w == nil {
			continue // a directory of the original image
		}
		if g.Typ != w.Typ || g.Perm != w.Perm || g.UID != w.UID || g.GID != w.GID || g.Links != w.Links ||
			(w.Size >= 0 && g.Size != w.Size) || (w.Typ != 'd' && g.Content != w.Content) || g.Xattrs != w.Xattrs ||
			(w.Mtime != 0 && (g.Mtime != w.Mtime || g.Nsec != w.Nsec)) {
			report("%s:\n got  %c %o %d:%d links %d size %d %s %s mtime %d.%d\n want %c %o %d:%d links %d size %d %s %s mtime %d.%d",
				p, g.Typ, g.Perm, g.UID, g.GID, g.Links, g.Size, g.Content, g.Xattrs, g.Mtime, g.Nsec,
				w.Typ, w.Perm, w.UID, w.GID, w.Links, w.Size, w.Content, w.Xattrs, w.Mtime, w.Nsec)
		}
	}
	for p, g := range got {
		if _, ok := want[p]; ok {
			continue
		}
		o := orig[p]
		if o == nil {
			report("%s: unexpected", p)
			continue
		}
		if o.Typ != g.Typ || o.Content != g.Content || o.Size != g.Size && o.Typ != 'd' || o.Xattrs != g.Xattrs {
			report("%s: an original file changed", p)
		}
	}
	for p := range orig {
		if got[p] == nil {
			report("%s: an original file disappeared", p)
		}
	}
}

// checkLinux compares what debugfs (Linux's reader) extracts from the model's subtree
func checkLinux(t *testing.T, img, base string, m *model) {
	t.Helper()
	out := t.TempDir()
	src := "/"
	if base != "" {
		src = "/" + base
	}
	exec.Command("debugfs", "-R", fmt.Sprintf("rdump %q %s", src, out), img).CombinedOutput()
	// rdump keeps the modes: make everything readable
	filepath.Walk(out, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode()&os.ModeSymlink == 0 {
			if info.IsDir() {
				os.Chmod(p, 0755)
			} else {
				os.Chmod(p, 0644)
			}
		}
		return nil
	})
	root := out
	if base != "" {
		root = filepath.Join(out, filepath.Base(base))
	}
	start := m.root
	if base != "" {
		_, start, _ = m.lookup(base)
	}
	bad := 0
	var walk func(n *mnode, dir, rel string)
	walk = func(n *mnode, dir, rel string) {
		for name, c := range n.children {
			if c.foreign {
				continue
			}
			p := filepath.Join(dir, name)
			switch c.typ {
			case 'f':
				b, err := os.ReadFile(p)
				if err != nil || crcOf(b) != crcOf(c.data) || len(b) != len(c.data) {
					bad++
					if bad < 10 {
						t.Errorf("debugfs: %s/%s: %d bytes %s, want %d %s (%v)", rel, name, len(b), crcOf(b), len(c.data), crcOf(c.data), err)
					}
				}
			case 'l':
				tg, err := os.Readlink(p)
				if err != nil || tg != c.target {
					bad++
					if bad < 10 {
						t.Errorf("debugfs: %s/%s: link %q, want %q (%v)", rel, name, tg, c.target, err)
					}
				}
			case 'd':
				walk(c, p, rel+"/"+name)
			}
		}
	}
	walk(start, root, base)
}

func TestWrites(t *testing.T) {
	walker := e4walk(t)
	srcRoot := t.TempDir()
	srcs := map[string]string{}
	var profiles []writeProfile
	for _, p := range ext4img.Profiles() {
		wp := writeProfile{p, 4, 250}
		switch p.Name {
		case "mmp":
			wp.batches = 2 // every read-write mount waits for the MMP interval
		case "64k":
			wp.ops = 150
		}
		profiles = append(profiles, wp)
	}
	// the sources first (shared by profiles), then the profiles in parallel
	for _, p := range profiles {
		if _, ok := srcs[p.SourceKey()]; !ok {
			dir := filepath.Join(srcRoot, p.SourceKey())
			if err := ext4img.MakeSource(dir, p.O); err != nil {
				t.Fatal(err)
			}
			srcs[p.SourceKey()] = dir
		}
	}
	for i, p := range profiles {
		i, p := i, p
		t.Run(p.Name, func(t *testing.T) {
			t.Parallel()
			// WRITE_TEST_KEEP=dir keeps each profile's image and scripts there
			work := t.TempDir()
			if keep := os.Getenv("WRITE_TEST_KEEP"); keep != "" {
				work = filepath.Join(keep, p.Name)
				os.RemoveAll(work)
				os.MkdirAll(work, 0755)
			}
			img := filepath.Join(work, "fs.img")
			if err := ext4img.Build(p.Profile, srcs[p.SourceKey()], img); err != nil {
				t.Fatal(err)
			}
			orig := walkImage(t, walker, p.Sector, img)
			bs := 4096
			for k, a := range p.Mkfs {
				if a == "-b" {
					bs, _ = strconv.Atoi(p.Mkfs[k+1])
				}
			}
			// WRITE_TEST_SEED and WRITE_TEST_SCALE (batches times this) vary the runs
			seed := int64(1000 + i)
			if v, err := strconv.ParseInt(os.Getenv("WRITE_TEST_SEED"), 10, 64); err == nil {
				seed += v * 7919
			}
			if v, err := strconv.Atoi(os.Getenv("WRITE_TEST_SCALE")); err == nil && v > 0 {
				p.batches *= v
			}
			m := &model{root: newDir(0755), r: rand.New(rand.NewSource(seed)), bs: bs,
				maxData: int64(p.SizeMB) << 20 / 4, held: map[string]*mnode{}, nameMax: 255, xattrs: true,
				slowLnk: bs - 1, devices: true}
			if m.slowLnk > 3000 {
				m.slowLnk = 3000
			}
			m.root.foreign = true
			feat, _ := exec.Command("dumpe2fs", "-h", img).CombinedOutput()
			m.extents = strings.Contains(string(feat), " extent")
			m.nsec = !regexp.MustCompile(`Inode size:\s+128\n`).Match(feat)
			m.project = strings.Contains(string(feat), " project")
			// the image's directories hold our entries too (htree inserts into Linux's indexes)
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
			base := "w"
			m.root.children[base] = newDir(0755)
			script0 := []string{"mkdir w 755"}
			for b := 0; b < p.batches; b++ {
				sc := script0
				script0 = nil
				var tries []tryOp
				for len(sc) < p.ops {
					m.gen(&sc, &tries, base)
				}
				for path := range m.held {
					sc = append(sc, "release "+path)
				}
				for path, n := range m.held {
					delete(m.held, path)
					if n.names == 0 && !m.isHeld(n) {
						m.used -= int64(len(n.data))
					}
				}
				sfile := filepath.Join(work, fmt.Sprintf("batch%d.txt", b))
				if os.Getenv("WRITE_TEST_KEEP") != "" {
					copyFile(img, filepath.Join(work, fmt.Sprintf("before%d.img", b)))
				}
				os.WriteFile(sfile, []byte(strings.Join(sc, "\n")+"\n"), 0644)
				args := []string{"-w", img, "run", sfile}
				if p.Sector != 0 {
					args = append([]string{"-s", strconv.Itoa(p.Sector)}, args...)
				}
				out, err := exec.Command(walker, args...).Output()
				if err != nil {
					msg := ""
					if ee, ok := err.(*exec.ExitError); ok {
						msg = string(ee.Stderr)
					}
					t.Fatalf("batch %d: %v\n%s\nscript: %s", b, err, tail(msg), sfile)
				}
				results := map[int]bool{}
				for _, line := range strings.Split(string(out), "\n") {
					f := strings.Fields(line)
					if len(f) == 3 && f[0] == "try" {
						n, _ := strconv.Atoi(f[1])
						results[n] = f[2] == "OK"
					}
				}
				// line numbers: expect lines count as lines of their own
				lineOf := map[int]int{}
				ln := 0
				for k, s := range sc {
					ln += strings.Count(s, "\n") + 1
					lineOf[k+1] = ln
				}
				for _, tr := range tries {
					ok, seen := results[lineOf[tr.line]]
					if !seen {
						t.Fatalf("batch %d: no result for try line %d", b, lineOf[tr.line])
					}
					tr.apply(ok)
				}
				fsck(t, img, fmt.Sprintf("batch %d (%s)", b, sfile))
				checkTree(t, walkImage(t, walker, p.Sector, img), orig, m.manifest())
				if t.Failed() {
					t.Fatalf("after batch %d (%s)", b, sfile)
				}
			}
			checkLinux(t, img, base, m)
		})
	}
}


func copyFile(src, dst string) {
	exec.Command("cp", "--sparse=always", src, dst).Run()
}
