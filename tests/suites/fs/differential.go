// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"winvol.test/internal/harness"
)

// Differential tests run a third-party suite, whose expectations were written for other
// setups, on the file system on a plain disk (the baseline) and on WinLUKS: nothing that
// passes on the plain disk may fail on WinLUKS. On the plain stack they only make (and
// sanity-check) the baseline, which the WinLUKS instance reuses within a run.

// Outcome is one test of a suite: whether it passed, and its message.
type Outcome struct {
	OK     bool
	State  string
	Detail string
}

// Outcomes are a suite's results by test name.
type Outcomes map[string]Outcome

func (o Outcomes) passing() map[string]bool {
	p := map[string]bool{}
	for k, v := range o {
		if v.OK {
			p[k] = true
		}
	}
	return p
}

// baseline runs a suite on the file system on a plain disk, once per run (the instances on
// both stacks share it).
func baseline(c *harness.Ctx, suite string, size int64, run func(v *harness.Volume) Outcomes) Outcomes {
	return c.Cache(suite+"@"+c.FS.Name()+"@plain", func() any {
		v := c.NewVolume(harness.VolumeSpec{ID: strings.ToLower(c.Test.ID) + "b", Size: size, Stack: harness.StackPlain, Label: "BASE"})
		res := run(v)
		v.Unmount()
		v.Unplug()
		os.Remove(v.Image)
		return res
	}).(Outcomes)
}

// differential runs a suite as a differential test: on the plain stack it checks that enough
// passes for the comparison to mean something; on WinLUKS it runs the suite there too and
// returns the regressions.
func differential(c *harness.Ctx, suite string, size int64, minPass int, run func(v *harness.Volume) Outcomes) []string {
	base := baseline(c, suite, size, run)
	ok := base.passing()
	var failing []string
	for k, v := range base {
		if !v.OK {
			failing = append(failing, k)
		}
	}
	sort.Strings(failing)
	if c.Stack == harness.StackPlain {
		for _, k := range failing {
			c.Logf("%s %s fails on the plain disk (not compared): %s", suite, k, head(base[k].Detail, 200))
		}
		c.Expect(len(ok) >= minPass, "%s: only %d tests pass on the plain disk: the comparison would prove little", suite, len(ok))
		c.Logf("%s on plain %s: %d tests, %d pass", suite, c.FS.Windows(), len(base), len(ok))
		return nil
	}
	c.Expect(len(ok) >= minPass, "%s: only %d tests pass on the plain disk: the comparison would prove little", suite, len(ok))
	v := c.NewVolume(harness.VolumeSpec{ID: strings.ToLower(c.Test.ID) + "w", Size: size, Label: "WINLUKS"})
	mine := run(v)
	var regress []string
	onlyMine := 0
	for k := range ok {
		if !mine[k].OK {
			m := mine[k]
			if m.State == "" {
				m.State = "missing"
			}
			regress = append(regress, fmt.Sprintf("%s %s: plain passes, WinLUKS %s %s", suite, k, m.State, head(m.Detail, 300)))
		}
	}
	for k, m := range mine {
		if m.OK && !ok[k] {
			onlyMine++
		}
	}
	sort.Strings(regress)
	c.Logf("%s: %d tests; plain %s passes %d, WinLUKS %d; passing on plain only: %d, on WinLUKS only: %d",
		suite, len(base), c.FS.Windows(), len(ok), len(mine.passing()), len(regress), onlyMine)
	c.ExpectChkdsk(v.Letter)
	v.Unmount()
	v.Unplug()
	v.HostCheck()
	v.Done()
	return regress
}

func head(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// minPass is a suite's sanity threshold: known for NTFS, any pass for other file systems
// (whose results the suites weren't written for).
func minPass(c *harness.Ctx, ntfs int) int {
	if c.FS.Name() == "ntfs" {
		return ntfs
	}
	return 1
}
