// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"winvol.test/internal/harness"
)

func init() {
	harness.Register(harness.Test{ID: "F15", Name: "fstests", Layer: harness.LayerFS, Run: fstests, Plain: true,
		Title: "winfsp-tests, winfstest and WinFsp's fsx (third-party Win32/NT file system suites), differential: nothing " +
			"that passes on a plain disk may fail on WinLUKS; chkdsk and the host find the volume consistent"})
}

const fstGuest = `C:\fstests`

const winfspTestsPS = `
$ErrorActionPreference = 'Continue'
$exe = '{{dir}}\winfsp\winfsp-tests-x64.exe'
$work = '{{letter}}:\wfs'
New-Item -ItemType Directory -Force $work | Out-Null
$tests = & $exe --external --resilient --list
foreach ($t in $tests) {
  $t = $t.Trim(); if (-not $t) { continue }
  Remove-Item -Recurse -Force "$work\*" -ErrorAction SilentlyContinue
  $p = Start-Process -FilePath $exe -ArgumentList '--external', '--resilient', $t -WorkingDirectory $work -NoNewWindow -PassThru ` + "`" + `
       -RedirectStandardOutput '{{dir}}\o.txt' -RedirectStandardError '{{dir}}\e.txt'
  if (-not $p.WaitForExit(180000)) { Stop-Process -Id $p.Id -Force; "RESULT $t TIMEOUT"; continue }
  $o = "$(Get-Content '{{dir}}\o.txt' -Raw)$(Get-Content '{{dir}}\e.txt' -Raw)"
  # a failed assertion ends the process (fail fast): the test's own "name.... OK" line decides
  if ($o -match ([regex]::Escape($t) + '\.+ OK')) { "RESULT $t OK" } else { $f = $o -replace '\s+', ' '; "RESULT $t FAIL " + $f.Substring(0, [Math]::Min(300, $f.Length)) }
}
"DONE"
`

const winfstestPS = `
$ErrorActionPreference = 'Continue'
$work = '{{letter}}:\wft'
New-Item -ItemType Directory -Force $work | Out-Null
Set-Location $work
$root = '{{dir}}\winfstest\t'
foreach ($f in Get-ChildItem $root -Recurse -Filter *.t | Sort-Object FullName) {
  $rel = $f.FullName.Substring($root.Length + 1).Replace('\', '/')
  $out = & '{{dir}}\python\python.exe' $f.FullName 2>&1
  foreach ($l in $out) {
    if ("$l" -match '^(not )?ok (\d+)(.*)$') { "TAP $rel $($Matches[2]) $(if ($Matches[1]) { 'FAIL' } else { 'OK' })$($Matches[3])" }
  }
  "FILE $rel $LASTEXITCODE"
}
"DONE"
`

// WinFsp's fsx port: mixed cached and uncached I/O on big files with big operations; close
// and reopen at random; an extended attribute as the "file"; a named stream. exfat, if set,
// replaces args on exFAT: there the first run's uncached writes past the valid data length go
// at a few hundred KB/s on a plain USB disk (over 70 minutes for a tenth of it), so it does
// fewer operations, on both stacks alike
var fsxRuns = []struct{ name, args, exfat string }{
	{"cached+uncached", "-N 20000 -S 11 -C -F 4194304 -o 1048576", "-N 2000 -S 11 -C -F 4194304 -o 1048576"},
	{"reopen", "-N 10000 -S 12 -c 40", ""},
	{"ea", "-e -N 500 -S 13", ""},
	{"stream", "-f fsxstream -N 10000 -S 14", ""},
}

var (
	resultRE = regexp.MustCompile(`(?m)^RESULT (\S+) (OK|FAIL|TIMEOUT)(.*)$`)
	tapRE    = regexp.MustCompile(`(?m)^TAP (\S+) (\d+) (OK|FAIL)(.*)$`)
	fsxResRE = regexp.MustCompile(`(?m)^FSXRESULT (\S+) (-?\d+)`)
)

func runSuite(c *harness.Ctx, script, letter string) string {
	r := c.PS(strings.NewReplacer("{{dir}}", fstGuest, "{{letter}}", letter).Replace(script), 2*time.Hour)
	out := strings.ReplaceAll(r.Stdout, "\r", "")
	c.Expect(strings.Contains(out, "DONE"), "the suite didn't finish on %s:\n%s\n%s", letter, head(out, 2000), head(r.Stderr, 1000))
	return out
}

func winfspTests(c *harness.Ctx, v *harness.Volume) Outcomes {
	res := Outcomes{}
	for _, m := range resultRE.FindAllStringSubmatch(runSuite(c, winfspTestsPS, v.Letter), -1) {
		res[m[1]] = Outcome{OK: m[2] == "OK", State: m[2], Detail: strings.TrimSpace(m[3])}
	}
	return res
}

func winfstest(c *harness.Ctx, v *harness.Volume) Outcomes {
	res := Outcomes{}
	for _, m := range tapRE.FindAllStringSubmatch(runSuite(c, winfstestPS, v.Letter), -1) {
		res[m[1]+"#"+m[2]] = Outcome{OK: m[3] == "OK", State: m[3], Detail: strings.TrimSpace(m[4])}
	}
	return res
}

func winfspFsx(c *harness.Ctx, v *harness.Volume) Outcomes {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Continue'\n$work = '" + v.Path("fsx") + "'\nNew-Item -ItemType Directory -Force $work | Out-Null\nSet-Location $work\n")
	for _, r := range fsxRuns {
		if r.exfat != "" && c.FS.Name() == "exfat" {
			r.args = r.exfat
		}
		fmt.Fprintf(&b, "Remove-Item -Force \"$work\\f_%[1]s*\" -ErrorAction SilentlyContinue\n"+
			"$o = & '%[3]s\\fsx\\fsx.exe' -q %[2]s f_%[1]s 2>&1 | Select-Object -Last 15\n"+
			"\"FSXRESULT %[1]s $LASTEXITCODE\"; if ($LASTEXITCODE) { $o | ForEach-Object { \"FSXOUT %[1]s $_\" } }\n", r.name, r.args, fstGuest)
	}
	b.WriteString("\"DONE\"\n")
	rr := c.PS(b.String(), 2*time.Hour)
	out := strings.ReplaceAll(rr.Stdout, "\r", "")
	c.Expect(strings.Contains(out, "DONE"), "fsx didn't finish on %s:\n%s\n%s", v.Letter, head(out, 2000), head(rr.Stderr, 1000))
	res := Outcomes{}
	for _, m := range fsxResRE.FindAllStringSubmatch(out, -1) {
		var detail []string
		for _, l := range strings.Split(out, "\n") {
			if p := "FSXOUT " + m[1] + " "; strings.HasPrefix(l, p) {
				detail = append(detail, l[len(p):])
			}
		}
		res[m[1]] = Outcome{OK: m[2] == "0", State: map[bool]string{true: "OK", false: "FAIL"}[m[2] == "0"], Detail: strings.Join(detail, "\n")}
	}
	return res
}

func fstests(c *harness.Ctx) {
	marker := c.FetchSuite("fetch-fstests.sh", "fstests/winfstest/winfstest.exe")
	root := filepath.Dir(filepath.Dir(marker))
	for _, sub := range []string{"winfsp", "winfstest", "python", "fsx"} {
		c.Must(c.G.PushTree(filepath.Join(root, sub), fstGuest+`\`+sub), "pushing %s", sub)
	}
	// the embeddable Python only searches the paths its ._pth file lists
	c.MustPS(fmt.Sprintf(`$pth = Get-ChildItem '%[1]s\python\python3*._pth' | Select-Object -First 1; `+
		`if (-not (Select-String -LiteralPath $pth.FullName -SimpleMatch '%[1]s\winfstest' -Quiet)) { Add-Content -LiteralPath $pth.FullName -Value '%[1]s\winfstest' }`, fstGuest), 0)
	var problems []string
	for _, s := range []struct {
		name string
		min  int
		run  func(*harness.Ctx, *harness.Volume) Outcomes
	}{{"winfsp-tests", 40, winfspTests}, {"winfstest", 200, winfstest}, {"winfsp-fsx", len(fsxRuns), winfspFsx}} {
		problems = append(problems, differential(c, s.name, GiB, minPass(c, s.min), func(v *harness.Volume) Outcomes { return s.run(c, v) })...)
	}
	c.Expect(len(problems) == 0, "tests that pass on a plain disk fail on WinLUKS:\n%s", strings.Join(problems[:min(40, len(problems))], "\n"))
}
