// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package harness

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"winvol.test/internal/fs"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/nbdcache"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
	"winvol.test/internal/vm"
)

// Passphrase is the default passphrase of the suite's containers.
const Passphrase = "correct horse battery 7"

// Env is what all tests of a run share.
type Env struct {
	Root string // the repository
	Work string // build/winluks-test: images, logs, results
	VM   *vm.Machine
	Seed uint64

	cache map[string]any // results shared between instances (differential baselines)
}

// Ctx is a test's context. Its helpers fail the test (like testing.T's Fatal) instead of
// returning errors: a test reads as the sequence of steps and checks it is.
type Ctx struct {
	*Env
	Test  *Test
	FS    fs.FileSystem // the file system under test (fs layer)
	Stack Stack         // what is under it (fs layer)
	G     *vm.Guest     // the administrator's guest session
	Seed  uint64        // the test's own seed (derived from the run's)
	// Ext4ExpectCorruption: the test mounts damaged ext4 images, so WinExt4 logging
	// corruption isn't a problem
	Ext4ExpectCorruption bool

	protected  []protected
	caches     []*nbdcache.Server
	letters    []string
	driverLog  string
	cleanupFns []func()
}

type protected struct {
	desc, image string
	off, length int64
	hash        string
}

// failure ends a test: a check that didn't hold (FAIL) or an error in the test's machinery (ERROR).
type failure struct {
	msg   string
	error bool
}

// Fatalf fails the test with a message.
func (c *Ctx) Fatalf(format string, args ...any) {
	panic(failure{msg: fmt.Sprintf(format, args...)})
}

// Expect fails the test unless cond holds.
func (c *Ctx) Expect(cond bool, format string, args ...any) {
	if !cond {
		c.Fatalf(format, args...)
	}
}

// Must ends the test with an error if err isn't nil (the test couldn't do what it meant to).
func (c *Ctx) Must(err error, what string, args ...any) {
	if err != nil {
		panic(failure{msg: fmt.Sprintf(what, args...) + ": " + err.Error(), error: true})
	}
}

// Logf logs a line.
func (c *Ctx) Logf(format string, args ...any) { report.Logf(format, args...) }

// Path is a file in the work directory.
func (c *Ctx) Path(name string) string { return filepath.Join(c.Work, name) }

// Tool is a file in the guest's tool directory.
func (c *Ctx) Tool(name string) string { return c.G.ToolDir + `\` + name }

// Letter returns a drive letter for the test (P, Q, ...).
func (c *Ctx) Letter() string {
	l := string(rune('P' + len(c.letters)))
	c.letters = append(c.letters, l)
	return l
}

// Defer runs fn when the test ends (before the standard cleanup), in reverse order.
func (c *Ctx) Defer(fn func()) { c.cleanupFns = append(c.cleanupFns, fn) }

// Cache returns a value computed once per run (key: what it is, e.g. a baseline's name).
func (c *Ctx) Cache(key string, compute func() any) any {
	if v, ok := c.cache[key]; ok {
		return v
	}
	v := compute()
	c.cache[key] = v
	return v
}

// ---- host images ----

// Container makes a LUKS container image (plain: a plaintext payload image to encrypt, or "").
func (c *Ctx) Container(name string, f luks.Format, payload int64, plain string) *luks.Container {
	return c.ContainerWith(name, f, payload, plain, Passphrase)
}

// ContainerWith makes a container with another passphrase.
func (c *Ctx) ContainerWith(name string, f luks.Format, payload int64, plain, pass string) *luks.Container {
	ct, err := luks.Create(name, c.Path(name+".luks"), []byte(pass), f, payload, plain)
	c.Must(err, "making container %s", name)
	return ct
}

// PatternContainer makes a container whose payload holds blktest's generation-0 pattern.
func (c *Ctx) PatternContainer(name string, f luks.Format, payload int64, seed uint64) *luks.Container {
	plain := c.Path(name + "_plain.img")
	c.Must(pattern.WriteImage(plain, payload, seed), "writing the pattern")
	defer os.Remove(plain)
	return c.Container(name, f, payload, plain)
}

// FSContainer makes a container holding a file system made on the host (with the
// container's sector size), with files in its root.
func (c *Ctx) FSContainer(name string, f luks.Format, payload int64, fsys fs.FileSystem, files image.Files) *luks.Container {
	plain := c.Path(name + "_plain.img")
	defer os.Remove(plain)
	label := strings.ToUpper(name)
	if len(label) > 11 {
		label = label[:11]
	}
	c.Must(fsys.Mkfs(plain, payload, label, f.EncSector(), files), "making %s for %s", fsys.Windows(), name)
	return c.Container(name, f, payload, plain)
}

// Protect records a region (normally a LUKS header) that must be unchanged when the test ends.
func (c *Ctx) Protect(desc, img string, off, length int64) {
	h, err := image.RegionSHA256(img, off, length)
	c.Must(err, "hashing %s", img)
	c.protected = append(c.protected, protected{desc, img, off, length, h})
}

// ProtectHeader protects a container's header area in its own image.
func (c *Ctx) ProtectHeader(ct *luks.Container) { c.Protect(ct.Name, ct.Path, 0, ct.DataOffset) }

func (c *Ctx) checkProtected(img string) {
	var keep []protected
	for _, p := range c.protected {
		if p.image != img {
			keep = append(keep, p)
			continue
		}
		h, err := image.RegionSHA256(p.image, p.off, p.length)
		c.Must(err, "hashing %s", img)
		c.Expect(h == p.hash, "LUKS header changed: %s", p.desc)
	}
	c.protected = keep
}

// RewriteHeader checks a protected image's header, rewrites its LUKS2 JSON and protects the new header.
func (c *Ctx) RewriteHeader(ct *luks.Container, edit func(md map[string]any)) {
	c.checkProtected(ct.Path)
	c.Must(luks.RewriteJSON(ct.Path, edit), "rewriting the header of %s", ct.Name)
	c.Protect(ct.Name+" (rewritten)", ct.Path, 0, ct.DataOffset)
}

// DoneWith checks the protected regions of an image, then deletes it.
func (c *Ctx) DoneWith(img string) {
	c.checkProtected(img)
	_ = os.Remove(img)
}

// ---- guest disks ----

// DiskOpts re-exports the VM's disk options.
type DiskOpts = vm.DiskOpts

// Attach plugs an image into the guest as test disk id and returns its disk number.
func (c *Ctx) Attach(id, img string, o DiskOpts) int {
	o.Serial = vm.SerialOf(id)
	c.Must(c.VM.Attach(id, img, o), "attaching %s", id)
	n, err := c.G.WaitDisk(o.Serial, time.Minute)
	c.Must(err, "attaching %s", id)
	if o.Cache != nil {
		c.Must(c.G.EnableWriteCache(o.Serial), "enabling the write cache of %s", id)
		n, err = c.G.WaitDisk(o.Serial, time.Minute)
		c.Must(err, "attaching %s", id)
	}
	return n
}

// Detach unplugs test disk id.
func (c *Ctx) Detach(id string) { c.Must(c.VM.Detach(id), "detaching %s", id) }

// DetachAll unplugs every test disk.
func (c *Ctx) DetachAll() { c.Must(c.VM.DetachAll(), "detaching the test disks") }

// DiskNumber waits for test disk id (after a reboot) and returns its number.
func (c *Ctx) DiskNumber(id string) int {
	n, err := c.G.WaitDisk(vm.SerialOf(id), time.Minute)
	c.Must(err, "finding disk %s", id)
	return n
}

// CacheDisk serves an image as a disk with a volatile write cache (see nbdcache).
func (c *Ctx) CacheDisk(id, img string, atom int) *nbdcache.Server {
	s, err := nbdcache.Start(img, c.Path("nbd_"+id+".sock"), atom)
	c.Must(err, "starting the cache disk %s", id)
	c.caches = append(c.caches, s)
	return s
}

// ---- guest commands ----

// PS runs a script; it can fail (the result says how), but not fail to run.
func (c *Ctx) PS(script string, timeout time.Duration) vm.PSResult {
	r, err := c.G.PS(script, timeout)
	c.Must(err, "PowerShell (%s)", report.Head(strings.TrimSpace(script), 200))
	return r
}

// MustPS runs a script that must succeed; returns its output.
func (c *Ctx) MustPS(script string, timeout time.Duration) string {
	out, err := c.G.MustPS(script, timeout)
	c.Must(err, "PowerShell")
	return out
}

// Winluks runs winluks.exe; returns its exit code and output.
func (c *Ctx) Winluks(args string, o vm.WinluksOpts) (int, string) {
	rc, out, err := c.G.Winluks(args, o)
	c.Must(err, "winluks %s", args)
	return rc, out
}

// Pass is a pointer to a passphrase, for WinluksOpts.
func Pass(s string) *string { return &s }

// Opened is the result of a successful open.
type Opened struct {
	Volume int    // the WinLUKS volume number
	Letter string // its drive letter, if it got one
	Output string
}

var (
	volRE    = regexp.MustCompile(`\(volume (\d+)`)
	letterRE = regexp.MustCompile(` as ([A-Z]):`)
)

// Open opens a container; it must succeed.
func (c *Ctx) Open(dev, pass, args string) Opened {
	rc, out := c.Winluks("open "+dev+" "+args, vm.WinluksOpts{Passphrase: &pass})
	c.Expect(rc == 0, "open %s %s: exit code %d, expected 0:\n%s", dev, args, rc, out)
	m := volRE.FindStringSubmatch(out)
	c.Expect(m != nil, "open %s: no volume number in:\n%s", dev, out)
	v, _ := strconv.Atoi(m[1])
	o := Opened{Volume: v, Output: out}
	if l := letterRE.FindStringSubmatch(out); l != nil {
		o.Letter = l[1]
	}
	return o
}

// OpenFails opens a container expecting the exit code rc; returns the output.
func (c *Ctx) OpenFails(dev, pass, args string, rc int) string {
	got, out := c.Winluks("open "+dev+" "+args, vm.WinluksOpts{Passphrase: &pass})
	c.Expect(got == rc, "open %s %s: exit code %d, expected %d:\n%s", dev, args, got, rc, out)
	return out
}

// Close closes a volume (by letter, number, name or --all); it must succeed.
func (c *Ctx) Close(target string) string { return c.CloseRC(target, false, 0) }

// ForceClose closes a volume although it is in use.
func (c *Ctx) ForceClose(target string) string { return c.CloseRC(target, true, 0) }

// CloseRC closes a volume expecting the exit code rc.
func (c *Ctx) CloseRC(target string, force bool, rc int) string {
	args := "close " + target
	if force {
		args += " --force"
	}
	got, out := c.Winluks(args, vm.WinluksOpts{})
	c.Expect(got == rc, "%s: exit code %d, expected %d:\n%s", args, got, rc, out)
	return out
}

// Status is "winluks status".
func (c *Ctx) Status() string {
	_, out := c.Winluks("status", vm.WinluksOpts{Timeout: 2 * time.Minute})
	return out
}

// ExpectNoneOpen fails unless no container is open.
func (c *Ctx) ExpectNoneOpen(why string) {
	st := c.Status()
	c.Expect(strings.Contains(st, "no containers are open"), "%s:\n%s", why, st)
}

// SHA hashes a guest file.
func (c *Ctx) SHA(path string) string {
	h, err := c.G.SHA256(path)
	c.Must(err, "hashing %s", path)
	return h
}

// Text reads a guest text file ("" if missing).
func (c *Ctx) Text(path string) string { return c.G.Text(path) }

// Spawn starts a guest command line that outlives the WinRM shell, its output to outFile.
func (c *Ctx) Spawn(cmd, outFile string) int {
	pid, err := c.G.Spawn(fmt.Sprintf("cmd /c %s > %s 2>&1", cmd, outFile))
	c.Must(err, "starting %s", cmd)
	return pid
}

// WaitPIDs waits until none of the processes runs.
func (c *Ctx) WaitPIDs(pids []int, timeout time.Duration) {
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(5 * time.Second) {
		alive := false
		for _, p := range pids {
			if c.G.Alive(p) {
				alive = true
				break
			}
		}
		if !alive {
			return
		}
	}
	c.Fatalf("processes %v still running after %s", pids, timeout)
}

// Push copies host files into the guest's tool directory.
func (c *Ctx) Push(paths ...string) { c.Must(c.G.Push(c.G.ToolDir, paths...), "pushing files") }

// TreeGuest is where PushTree puts the test tree in the guest.
const TreeGuest = `C:\wltree`

// PushTree makes the deterministic test tree on the host, copies it to TreeGuest and
// returns its hashes.
func (c *Ctx) PushTree() image.Tree {
	t, err := image.MakeTree(c.Path("tree"), c.Seed)
	c.Must(err, "making the test tree")
	c.Must(c.G.PushTree(c.Path("tree"), TreeGuest), "pushing the test tree")
	return t
}

// CopyTree copies TreeGuest to letter:\sub with robocopy.
func (c *Ctx) CopyTree(letter, sub string) {
	out := c.PS(fmt.Sprintf(`robocopy %s %s:\%s /E /R:0 /W:0 /NFL /NDL /NJH /NP; "RC=$LASTEXITCODE"`, TreeGuest, letter, sub), 30*time.Minute).Stdout
	m := regexp.MustCompile(`RC=(\d+)`).FindStringSubmatch(out)
	ok := false
	if m != nil {
		n, _ := strconv.Atoi(m[1])
		ok = n < 8
	}
	c.Expect(ok, "robocopy to %s: failed:\n%s", letter, report.Tail(out, 2000))
}

// GuestTree hashes a guest directory.
func (c *Ctx) GuestTree(root string) image.Tree {
	t, err := c.G.TreeHashes(root)
	c.Must(err, "hashing %s", root)
	return t
}

// Bugchecks lists the guest's crash dumps.
func (c *Ctx) Bugchecks() []string { return c.G.Bugchecks() }

// ExpectNoNewBugchecks fails if crash dumps appeared since before.
func (c *Ctx) ExpectNoNewBugchecks(before []string) {
	now := c.Bugchecks()
	c.Expect(strings.Join(now, "|") == strings.Join(before, "|"), "crash dumps appeared: %v", now)
}

// ---- file system checks ----

// Chkdsk runs a read-only chkdsk of letter: (with the file system under test's tolerances).
func (c *Ctx) Chkdsk(letter string) (bool, string) {
	if c.FS != nil && c.FS.Caps().HostOnly {
		return true, "chkdsk doesn't know " + c.FS.Windows()
	}
	out := c.PS(fmt.Sprintf(`chkdsk %s: 2>&1 | Out-String -Width 200; "CHKDSK_RC=$LASTEXITCODE"`, letter), 30*time.Minute).Stdout
	m := regexp.MustCompile(`CHKDSK_RC=(\d+)`).FindStringSubmatch(out)
	ok := m != nil && m[1] == "0" && strings.Contains(out, "found no problems")
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r", "\n"), "\n") {
		t := strings.TrimSpace(l)
		if t != "" && !strings.HasPrefix(t, "Progress:") && !strings.HasPrefix(t, "Phase duration") {
			lines = append(lines, strings.TrimRight(l, " "))
		}
	}
	out = strings.Join(lines, "\n")
	if !ok && c.FS != nil {
		if tol, why := c.FS.ChkdskTolerates(out); tol {
			c.Logf("chkdsk %s: %s", letter, why)
			ok = true
		} else if why != "" {
			out += "\n(" + why + ")"
		}
	}
	return ok, out
}

// ExpectChkdsk fails unless chkdsk finds letter: clean (file systems Windows can't check
// are checked on the host, by HostCheck or HostVerify).
func (c *Ctx) ExpectChkdsk(letter string) {
	ok, out := c.Chkdsk(letter)
	c.Expect(ok, "chkdsk %s: reported problems:\n%s", letter, report.Tail(out, 3000))
}

// Format formats letter: with the file system under test.
func (c *Ctx) Format(letter, label string) {
	out := c.PS(fmt.Sprintf(`format %s: /FS:%s /Q /Y /V:%s 2>&1 | Out-String; "RC=$LASTEXITCODE"`, letter, c.FS.Windows(), label),
		30*time.Minute).Stdout
	c.Expect(strings.Contains(out, "RC=0"), "format %s: as %s failed:\n%s", letter, c.FS.Windows(), report.Tail(out, 2000))
}

// HostCheckFS checks a plaintext file system image with the host's checker.
func (c *Ctx) HostCheckFS(img, what string) {
	ok, out, err := c.FS.Check(img)
	c.Must(err, "checking %s", what)
	c.Expect(ok, "%s: the host's %s check reports problems:\n%s", what, c.FS.Windows(), report.Tail(out, 2000))
}

// HostReadFS reads a plaintext file system image's files on the host.
func (c *Ctx) HostReadFS(img string) image.Tree {
	t, err := c.FS.Read(img, c.Work)
	c.Must(err, "reading %s on the host", img)
	return t
}

// Decrypt decrypts a container's payload (as it sits in disk at base, or in its own image)
// into a new image; the caller removes it.
func (c *Ctx) Decrypt(ct *luks.Container) string {
	out := c.Path(ct.Name + "_dec.img")
	c.Must(ct.DecryptTo(out, "", 0), "decrypting %s", ct.Name)
	return out
}

// errorsAs is errors.As (kept for the runner).
var errorsAs = errors.As
