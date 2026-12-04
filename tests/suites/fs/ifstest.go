// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"winvol.test/internal/harness"
)

func init() {
	harness.Register(harness.Test{ID: "F14", Name: "ifstest", Layer: harness.LayerFS, Run: ifstest, Plain: true, Reboots: true,
		Title: "IfsTest (Microsoft's IFS test kit from the HLK; every group, the storage logo's settings), differential: " +
			"nothing that passes on a plain disk may fail on WinLUKS; chkdsk and the host find the volume consistent"})
}

const ifsGuest = `C:\ifstest`

// The storage logo's arguments (ifstest_storagelogo.cmd) on every group, without /p (a
// paging file on the volume: WinLUKS refuses that by design, see F10). /r: the second volume
// some tests need; /u /U: the user ifscfg.exe creates; -d: the file system driver's device.
const ifsArgs = "/N 23456789AB /T /m /E -R /j /r C: -d %s /u ifstest /U *rw53w52"

var ifsDriver = map[string]string{"ntfs": `\Ntfs`, "exfat": `\exfat`}

const ifsRunPS = `
$ErrorActionPreference = 'Continue'
Set-Location '{{dir}}'
Remove-Item -Force '{{dir}}\{{tag}}.*' -ErrorAction SilentlyContinue
$a = @('{{letter}}:') + ('{{args}}' -split ' ') + @('/n', '{{dir}}\{{tag}}.log') + ('{{excl}}' -split ' ' | Where-Object { $_ })
$p = Start-Process -FilePath '{{dir}}\ifstest.exe' -ArgumentList $a -WorkingDirectory '{{dir}}' -PassThru -WindowStyle Hidden ` + "`" + `
     -RedirectStandardOutput '{{dir}}\{{tag}}.out' -RedirectStandardError '{{dir}}\{{tag}}.err'
$null = $p.Handle
# a watchdog: a test that makes no progress (no log output) for {{stallmin}} minutes is hung
$deadline = (Get-Date).AddMilliseconds({{ms}}); $len = -1; $since = Get-Date
while (-not $p.WaitForExit(30000)) {
    $n = (Get-Item '{{dir}}\{{tag}}.log' -ErrorAction SilentlyContinue).Length
    if ($n -ne $len) { $len = $n; $since = Get-Date }
    if (((Get-Date) - $since).TotalMinutes -ge {{stallmin}}) { Stop-Process -Id $p.Id -Force; $p.WaitForExit(60000) | Out-Null; "IFSTEST STALLED"; exit }
    if ((Get-Date) -gt $deadline) { Stop-Process -Id $p.Id -Force; "IFSTEST TIMEOUT"; exit }
}
"IFSTEST EXIT $($p.ExitCode)"
`

// ifsStall is how long a test may go without log output before it counts as hung; IfsTest
// then runs again without it, at most ifsRestarts times.
const (
	ifsStall    = 15 * time.Minute
	ifsRestarts = 3
)

var (
	ifsTestRE   = regexp.MustCompile(`\+TEST\+(\w+)\s*:`)
	ifsStatusRE = regexp.MustCompile(`Status-Test: (\w+):(\w+)`)
	ifsFieldRE  = regexp.MustCompile(`^(\w[\w ]*?)\s*:(.*)$`)
)

// ifsLastStarted is the Group:Test that a log's last start-of-test line names.
func ifsLastStarted(text string) string {
	m := ifsStatusRE.FindAllStringSubmatch(text, -1)
	if len(m) == 0 {
		return ""
	}
	return m[len(m)-1][1] + ":" + m[len(m)-1][2]
}

// ifsParse reads IfsTest's ntlog log: the worst state of each Group:Test.
func ifsParse(text string) Outcomes {
	rank := map[string]int{"PASS": 0, "WARN": 1, "BLOCK": 2, "FAIL": 3}
	sevState := map[string]string{"SEV1": "FAIL", "SEV2": "FAIL", "SEV3": "FAIL", "ABORT": "FAIL", "BLOCK": "BLOCK", "WARN": "WARN"}
	res := Outcomes{}
	cur := ""
	var sev string
	var lines []string
	inEntry := false
	set := func(key, state, detail string) {
		res[key] = Outcome{OK: state == "PASS" || state == "WARN", State: state, Detail: detail}
	}
	finish := func() {
		if !inEntry {
			return
		}
		inEntry = false
		f := map[string]string{}
		for _, l := range lines {
			if m := ifsFieldRE.FindStringSubmatch(l); m != nil {
				f[strings.TrimSpace(m[1])] = strings.TrimSpace(m[2])
			}
		}
		key := cur
		if g, ok := f["Group"]; ok {
			if t, ok := f["Test"]; ok && g != t {
				key = g + ":" + t
			}
		}
		if key == "" {
			return
		}
		state := sevState[sev]
		old := res[key].State
		if old == "" {
			old = "PASS"
		}
		if state != "" && rank[state] > rank[old] {
			set(key, state, head(strings.Join(strings.Fields(strings.Join(lines, " ")), " "), 400))
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if loc := ifsTestRE.FindStringSubmatchIndex(line); loc != nil {
			finish()
			kind := line[loc[2]:loc[3]]
			if t := ifsStatusRE.FindStringSubmatch(line); t != nil {
				cur = t[1] + ":" + t[2]
				if _, ok := res[cur]; !ok {
					set(cur, "PASS", "")
				}
			} else if _, ok := sevState[kind]; ok {
				inEntry, sev, lines = true, kind, []string{line[loc[1]:]}
			}
		} else if inEntry {
			if strings.HasPrefix(line, "WDKTUID") {
				finish()
			} else {
				lines = append(lines, line)
			}
		}
	}
	finish()
	return res
}

func ifstest(c *harness.Ctx) {
	kit := c.FetchSuite("fetch-ifstest.sh", "ifstest/kit/ntlog.dll")
	c.Must(c.G.PushTree(filepath.Dir(kit), ifsGuest), "pushing IfsTest")
	// what setupsystem.cmd does: save the security policy, create the test user and group, grant
	// the privileges, case-sensitive object names (needs a restart)
	c.MustPS(fmt.Sprintf(`Set-Location '%[1]s'; secedit /export /cfg '%[1]s\secedit.inf' | Out-Null; & .\ifscfg.exe`, ifsGuest), 5*time.Minute)
	c.Defer(func() {
		// restoresystem.cmd and cleanup_storagelogo.cmd
		c.PS(fmt.Sprintf(`net user IFSTEST /delete; net localgroup IFSCHILD /delete; `+
			`reg add 'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem' /v NtfsQuotaNotifyRate /t REG_DWORD /d 0xe10 /f; `+
			`reg add 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' /v obcaseinsensitive /t REG_DWORD /d 1 /f; `+
			`secedit /configure /db '%[1]s\secedit.sdb' /cfg '%[1]s\secedit.inf' /overwrite /quiet`, ifsGuest), 10*time.Minute)
		c.Must(c.VM.Reboot(15*time.Minute), "rebooting")
	})
	c.Must(c.VM.Reboot(15*time.Minute), "rebooting")
	drv, ok := ifsDriver[c.FS.Name()]
	if !ok {
		drv = `\` + c.FS.Windows()
	}
	dumps := c.Bugchecks()
	run := func(v *harness.Volume) Outcomes {
		tag := strings.ToLower(c.Test.ID) + "_" + string(v.Stack)
		t0 := time.Now()
		res := Outcomes{}
		var hung []string // Group:Test
		for attempt := 0; ; attempt++ {
			excl := ""
			for _, k := range hung {
				excl += " -t " + k[strings.Index(k, ":")+1:]
			}
			script := strings.NewReplacer("{{dir}}", ifsGuest, "{{tag}}", tag, "{{letter}}", v.Letter,
				"{{args}}", fmt.Sprintf(ifsArgs, drv), "{{excl}}", strings.TrimSpace(excl),
				"{{stallmin}}", fmt.Sprint(int(ifsStall.Minutes())), "{{ms}}", fmt.Sprint(3*3600*1000)).Replace(ifsRunPS)
			r := c.PS(script, 3*time.Hour+10*time.Minute)
			text := c.Text(ifsGuest + `\` + tag + ".log")
			_ = os.WriteFile(c.Path(fmt.Sprintf("%s_ifstest%d.log", tag, attempt)), []byte(text), 0o644)
			res = ifsParse(text)
			if strings.Contains(r.Stdout, "IFSTEST STALLED") && attempt < ifsRestarts {
				last := ifsLastStarted(text)
				if last == "" {
					c.Expect(false, "ifstest on %s stalled before its first test", v.Letter)
					break
				}
				c.Logf("ifstest on %s: %s made no progress for %s: hung; running IfsTest again without it", v.Letter, last, ifsStall)
				hung = append(hung, last)
				continue
			}
			c.Expect(strings.Contains(r.Stdout, "IFSTEST EXIT"), "ifstest on %s: didn't finish: %s %s", v.Letter, r.Stdout, head(r.Stderr, 500))
			break
		}
		for _, k := range hung {
			res[k] = Outcome{State: "HUNG", Detail: fmt.Sprintf("no progress for %s", ifsStall)}
		}
		counts := map[string]int{}
		for _, o := range res {
			counts[o.State]++
		}
		c.Logf("ifstest on %s (%s:): %d tests in %.0f s: PASS %d, WARN %d, BLOCK %d, FAIL %d, HUNG %d", v.Stack, v.Letter, len(res),
			time.Since(t0).Seconds(), counts["PASS"], counts["WARN"], counts["BLOCK"], counts["FAIL"], counts["HUNG"])
		return res
	}
	regress := differential(c, "ifstest", 2*GiB, minPass(c, 150), run)
	c.ExpectNoNewBugchecks(dumps)
	c.Expect(len(regress) == 0, "IfsTest tests that pass on a plain disk fail on WinLUKS (logs in %s):\n%s", c.Work, strings.Join(regress[:min(40, len(regress))], "\n"))
}
