// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package harness

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"winvol.test/internal/image"
	"winvol.test/internal/report"
	"winvol.test/internal/vm"
)

// Result is one instance's outcome.
type Result struct {
	Test    string `json:"test"`
	Layer   Layer  `json:"layer"`
	FS      string `json:"fs,omitempty"`
	Stack   Stack  `json:"stack,omitempty"`
	Title   string `json:"title"`
	Status  string `json:"status"` // PASS, FAIL, ERROR
	Seconds int    `json:"seconds"`
	Message string `json:"message,omitempty"`
}

// Options control a run.
type Options struct {
	Selection
	KeepGoing bool
	Verifier  bool // the suite under Driver Verifier, then the low-resources pass
	NoDeploy  bool
	Label     string // appended to instance names in results ("+verifier")
}

// NewEnv prepares a run's shared state.
func NewEnv(root string, seed uint64) (*Env, error) {
	work := filepath.Join(root, "build", "winluks-test")
	if err := os.MkdirAll(work, 0o755); err != nil {
		return nil, err
	}
	return &Env{Root: root, Work: work, VM: vm.New(filepath.Join(root, "vm"), work), Seed: seed, cache: map[string]any{}}, nil
}

// purgeStandby writes out modified pages and drops the standby list (what "winluks
// uninstall" does when the stop is pending).
const purgeStandby = `
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class WlPurge {
  [DllImport("ntdll.dll")] public static extern int NtSetSystemInformation(int c, ref int i, int l);
  [DllImport("ntdll.dll")] public static extern int RtlAdjustPrivilege(int p, bool e, bool t, out bool w);
}
'@
$wasOn = $false
[WlPurge]::RtlAdjustPrivilege(13, $true, $false, [ref]$wasOn) | Out-Null
$c = 3; [WlPurge]::NtSetSystemInformation(80, [ref]$c, 4) | Out-Null
$c = 4; [WlPurge]::NtSetSystemInformation(80, [ref]$c, 4) | Out-Null
`

var driverLogProblems = regexp.MustCompile(`self-test FAILED|differs from software|leak`)

// cleanup puts the VM back into its idle state and returns what was wrong.
func (c *Ctx) cleanup() []string {
	var problems []string
	for i := len(c.cleanupFns) - 1; i >= 0; i-- {
		func() {
			defer func() {
				if r := recover(); r != nil {
					problems = append(problems, fmt.Sprintf("test cleanup failed: %v", r))
				}
			}()
			c.cleanupFns[i]()
		}()
	}
	g := c.G
	if _, _, err := g.Winluks("close --all --force", vm.WinluksOpts{Timeout: 5 * time.Minute}); err != nil {
		problems = append(problems, "close --all failed: "+err.Error())
	}
	if err := c.VM.DetachAll(); err != nil {
		problems = append(problems, "detaching failed: "+err.Error())
	}
	if _, out, err := g.Winluks("log", vm.WinluksOpts{Timeout: time.Minute}); err == nil {
		c.driverLog = out
	} else {
		c.driverLog = "(couldn't read the driver log: " + err.Error() + ")"
	}
	// Every test must leave nothing behind: the idle driver unloads (a leaked device object,
	// e.g. a file system still mounted on a closed volume, keeps it in STOP_PENDING). Pages
	// the memory manager still caches for files of a closed volume hold its device object too
	// (harmless, and "winluks uninstall" releases them the same way): drop the standby list
	// before calling it a leak.
	wait := "for ($i = 0; $i -lt 15; $i++) { $s = (sc.exe query winluks | Select-String STATE); " +
		"if ($s -match 'STOPPED') { break }; Start-Sleep 1 }; \"DRIVER_STATE: $s\""
	out := g.Out("sc.exe stop winluks | Out-Null; "+wait, 2*time.Minute)
	if !strings.Contains(out, "STOPPED") {
		out = g.Out(purgeStandby+wait, 2*time.Minute)
		if strings.Contains(out, "STOPPED") {
			report.Logf("the driver unloaded once the standby list was purged (cached pages of a closed volume)")
		}
	}
	if !strings.Contains(out, "STOPPED") {
		problems = append(problems, "the idle driver didn't unload (leaked device object?): "+strings.TrimSpace(out))
	}
	problems = append(problems, c.ext4Cleanup()...)
	for _, s := range c.caches {
		s.Stop()
	}
	for _, p := range c.protected {
		h, err := image.RegionSHA256(p.image, p.off, p.length)
		if err == nil && h != p.hash {
			problems = append(problems, "LUKS header changed: "+p.desc)
		}
	}
	for _, l := range strings.Split(c.driverLog, "\n") {
		if driverLogProblems.MatchString(l) {
			problems = append(problems, "driver log: "+strings.TrimSpace(l))
		}
	}
	return problems
}

// runOne runs one instance and returns its result.
func (e *Env) runOne(i Instance, label string) Result {
	name := i.Name() + label
	report.Logf("===== %s: %s", name, i.Test.Title)
	seed := e.Seed + uint64(idNum(i.Test.ID))*7919
	if i.Test.Layer == LayerFS {
		seed += 1000003
	}
	c := &Ctx{Env: e, Test: i.Test, FS: i.FS, Stack: i.Stack, G: e.VM.Guest, Seed: seed}
	dumpsBefore := map[string]bool{}
	for _, d := range c.Bugchecks() {
		dumpsBefore[d] = true
	}
	t0 := time.Now()
	status, msg := "PASS", ""
	func() {
		defer func() {
			r := recover()
			if r == nil {
				return
			}
			if f, ok := r.(failure); ok {
				status, msg = "FAIL", f.msg
				if f.error {
					status = "ERROR"
				}
				return
			}
			status, msg = "ERROR", fmt.Sprintf("%v\n%s", r, debug.Stack())
		}()
		i.Test.Run(c)
	}()
	var problems []string
	vmOK := true
	switch {
	case e.VM.Hung():
		problems = append(problems, "QEMU hung (no answer on QMP)")
		vmOK = false
	case !e.VM.Guest.Wait(15 * time.Minute):
		problems = append(problems, "VM unreachable: "+e.VM.Diagnose("unreachable"))
		vmOK = false
	}
	if !vmOK {
		// the next test needs a working VM
		if err := e.VM.Recover(15 * time.Minute); err != nil {
			problems = append(problems, "recovering the VM: "+err.Error())
		}
	} else {
		problems = append(problems, c.cleanup()...)
		var fresh []string
		for _, d := range c.Bugchecks() {
			if !dumpsBefore[d] {
				fresh = append(fresh, d)
			}
		}
		if len(fresh) > 0 {
			sort.Strings(fresh)
			analysis := e.VM.Guest.AnalyzeDump(strings.Fields(fresh[len(fresh)-1])[0])
			problems = append(problems, fmt.Sprintf("BUGCHECK: %v\n%s", fresh, report.Tail(analysis, 4000)))
		}
		_ = os.WriteFile(filepath.Join(e.Work, "driverlog_"+safeName(name)+".txt"), []byte(c.driverLog), 0o644)
	}
	if len(problems) > 0 {
		if status == "PASS" {
			status = "FAIL"
		}
		msg = strings.TrimSpace(msg + "\n" + strings.Join(problems, "\n"))
	}
	if len(e.VM.BootRecoveries) > 0 {
		msg = strings.TrimSpace(msg + "\nboot recoveries (Windows Boot Manager, not our driver): " + strings.Join(e.VM.BootRecoveries, "; "))
		e.VM.BootRecoveries = nil
	}
	dt := time.Since(t0)
	line := fmt.Sprintf("===== %s: %s (%.0f s)", name, status, dt.Seconds())
	if msg != "" {
		line += "\n" + msg
	}
	report.Logf("%s", line)
	r := Result{Test: name, Layer: i.Test.Layer, Stack: i.Stack, Title: i.Test.Title, Status: status, Seconds: int(dt.Seconds()), Message: msg}
	if i.FS != nil {
		r.FS = i.FS.Name()
	}
	return r
}

func safeName(s string) string {
	return strings.NewReplacer("[", "_", "]", "", "@", "_", "+", "_").Replace(s)
}

// RunInstances runs instances in order; results go to results.json after each one.
func (e *Env) RunInstances(insts []Instance, o Options, prior []Result) []Result {
	results := prior
	for _, i := range insts {
		r := e.runOne(i, o.Label)
		results = append(results, r)
		e.saveResults(results)
		if r.Status != "PASS" && !o.KeepGoing {
			break
		}
	}
	return results
}

func (e *Env) saveResults(results []Result) {
	b, _ := json.MarshalIndent(results, "", " ")
	_ = os.WriteFile(filepath.Join(e.Work, "results.json"), b, 0o644)
}

// Verifier turns Driver Verifier on (flags, optional low-resources faults) or off, and reboots.
func (e *Env) Verifier(on bool, flags, faults string) error {
	g := e.VM.Guest
	script := "verifier /reset"
	if on {
		// One command: /faults alone resets the flags, /flags alone the faults. faults: the
		// low resources simulation's probability (1/10000), pool tags, applications and minutes
		// after boot before the first deliberate failure.
		script = "verifier /flags " + flags
		if faults != "" {
			script += " /faults " + faults
		}
		script += " /driver winluks.sys"
	}
	if _, err := g.PS(script, 2*time.Minute); err != nil {
		return err
	}
	if err := e.VM.Reboot(15 * time.Minute); err != nil {
		return err
	}
	out := g.Out("verifier /querysettings", 2*time.Minute)
	report.Logf("verifier: %s", report.Head(strings.Join(strings.Fields(out), " "), 300))
	return nil
}

// Summary logs the results and returns how many didn't pass.
func Summary(results []Result, started time.Time) int {
	report.Logf("===== summary")
	bad := 0
	for _, r := range results {
		report.Logf("%-24s %-5s %5d s  %s", r.Test, r.Status, r.Seconds, report.Head(r.Title, 150))
	}
	for _, r := range results {
		if r.Status != "PASS" {
			bad++
			if r.Message != "" {
				report.Logf("%s: %s", r.Test, report.Tail(r.Message, 3000))
			}
		}
	}
	report.Logf("%d/%d passed in %.0f min", len(results)-bad, len(results), time.Since(started).Minutes())
	return bad
}
