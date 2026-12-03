// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
	"winvol.test/internal/report"
	"winvol.test/internal/vm"
)

func init() {
	harness.Register(harness.Test{ID: "F17", Name: "lowres", Layer: harness.LayerFS, Run: lowres, LowResources: true,
		Title: "low-resources simulation (Driver Verifier fails allocations at random): open/write/verify/forced-close loops; " +
			"opens and I/O may fail, but nothing may crash, hang, leak or read back wrong; allocations must really fail"})
}

var (
	lowresFailedRE = regexp.MustCompile(`(?i)allocations failed deliberately\s*:\s*(\d+)`)
	shaRE          = func(k string) *regexp.Regexp { return regexp.MustCompile(k + `=([0-9a-f]{64})`) }
)

const lowresRoundPS = `$ErrorActionPreference = 'Stop'
function Get-Sha($p) { $h = [Security.Cryptography.SHA256]::Create(); [BitConverter]::ToString($h.ComputeHash([IO.File]::ReadAllBytes($p))).Replace('-', '').ToLower() }
try { "X=$(Get-Sha '{{l}}:\x.bin')" } catch { "XFAIL: $($_.Exception.Message)" }
try { "W=$(Get-Sha '{{l}}:\w.bin')" } catch { "WFAIL: $($_.Exception.Message)" }
$b = New-Object byte[] 4194304; (New-Object Random {{i}}).NextBytes($b)
try {
  $fs = New-Object IO.FileStream('{{l}}:\w.bin', 'Create', 'Write', 'None')
  try { $fs.Write($b, 0, $b.Length); $fs.Flush($true) } finally { $fs.Dispose() }
  "WRITTEN=$([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-', '').ToLower())"
} catch { "WRITEFAIL: $($_.Exception.Message)" }
`

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(l[len(l)-1])
}

func lowres(c *harness.Ctx) {
	time.Sleep(90 * time.Second) // the simulation's delay after boot (1 minute) is over
	// the file system is made on the host (opens may fail at random from here on): with a file
	// to read back, where the host tools can put one in
	files := hostFiles(c, image.Files{"x.bin": pattern.Bytes(1, 1, 1<<20)})
	hx := files.Tree()["x.bin"]
	ct := c.FSContainer("lowres", luks.Default(), 128*MiB, c.FS, files)
	c.ProtectHeader(ct)
	dev := fmt.Sprintf("disk%d", c.Attach("lowres", ct.Path, harness.DiskOpts{}))
	l := c.Letter()
	opened, forced, verified := 0, 0, 0
	expectW := ""
	reasons := map[string]int{}
	for i := 0; i < 60; i++ {
		rc, out := c.Winluks(fmt.Sprintf("open %s --letter %s", dev, l), vm.WinluksOpts{Passphrase: harness.Pass(pw), Timeout: 5 * time.Minute})
		if rc != 0 {
			why := head(lastLine(out), 160)
			reasons[why]++
			// nothing of ours may hold the disk when no container is open
			c.Expect(!strings.Contains(why, "in use") || !strings.Contains(c.Status(), "no containers are open"),
				"round %d: the disk is held although no container is open (a leaked handle):\n%s", i, out)
			continue
		}
		c.Expect(strings.Contains(out, "as "+l+":"), "round %d: the open succeeded without the drive letter it was asked for:\n%s", i, out)
		opened++
		// What an earlier round wrote and flushed successfully must read back exactly now, after
		// a close and reopen (so from the disk, through the decryption): even after a forced
		// close, and while allocations keep failing. Reads may fail; never be wrong.
		out = c.PS(strings.NewReplacer("{{l}}", l, "{{i}}", fmt.Sprint(i)).Replace(lowresRoundPS), 5*time.Minute).Stdout
		if m := shaRE("X").FindStringSubmatch(out); m != nil && hx != "" {
			c.Expect(m[1] == hx, "x.bin reads back wrong under low resources (round %d)\n%s", i, out)
		}
		if m := shaRE("W").FindStringSubmatch(out); m != nil && expectW != "" {
			c.Expect(m[1] == expectW, "w.bin, written and flushed in an earlier round, reads back different (round %d)\n%s", i, out)
			verified++
		}
		c.Expect(expectW == "" || !regexp.MustCompile(`WFAIL: .*(Could not find|cannot find)`).MatchString(out),
			"w.bin, written and flushed in an earlier round, is gone after the reopen (round %d)\n%s", i, out)
		for _, k := range []string{"XFAIL", "WFAIL", "WRITEFAIL"} {
			for _, m := range regexp.MustCompile(k+`: (.*)`).FindAllStringSubmatch(out, -1) {
				reasons[k+": "+head(strings.TrimSpace(m[1]), 120)]++
			}
		}
		// a failed write leaves w.bin in an unknown state: nothing to expect then
		expectW = ""
		if m := shaRE("WRITTEN").FindStringSubmatch(out); m != nil {
			expectW = m[1]
		}
		holder := -1
		if i%4 == 3 {
			var err error
			holder, err = c.G.HoldOpen(l+`:\held.txt`, 10*time.Minute)
			c.Must(err, "holding a file open")
		}
		// a close can fail under the simulation (the container then stays open, which is safe);
		// retry as a user would, until it is closed
		closed := false
		var cout string
		for attempt := 0; attempt < 30 && !closed; attempt++ {
			var rc int
			rc, cout = c.Winluks("close "+l+": --force", vm.WinluksOpts{Timeout: 5 * time.Minute})
			closed = rc == 0 || strings.Contains(c.Status(), "no containers are open")
			if !closed {
				reasons["close: "+head(lastLine(cout), 150)]++
			}
		}
		c.Expect(closed, "round %d: the container couldn't be closed in 30 attempts:\n%s", i, cout)
		if holder >= 0 {
			c.G.Kill(holder)
			forced++
		}
	}
	type kv struct {
		k string
		n int
	}
	var rs []kv
	for k, n := range reasons {
		rs = append(rs, kv{k, n})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].n > rs[j].n })
	for _, r := range rs {
		c.Logf("low resources: %d x %s", r.n, r.k)
	}
	q := c.PS("verifier /query | Out-String -Width 200", 2*time.Minute).Stdout
	failed := 0
	if m := lowresFailedRE.FindStringSubmatch(q); m != nil {
		fmt.Sscanf(m[1], "%d", &failed)
	}
	c.Logf("low resources: %d/60 opens succeeded (%d forced closes with an open file); %d flushed writes read back after a "+
		"reopen; allocations failed deliberately: %d", opened, forced, verified, failed)
	c.Expect(failed > 0, "the low resources simulation failed no allocation: the pass would prove nothing\n%s", report.Tail(q, 2500))
	c.Expect(opened >= 3 && verified >= 1, "too few opens (%d) or verified writes (%d) under the simulation: the pass would prove little", opened, verified)
}
