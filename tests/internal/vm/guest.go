// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package vm

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"winvol.test/internal/winrm"
)

// Guest is a user's session in the guest, through WinRM.
type Guest struct {
	m      *Machine
	client *winrm.Client
	User   string
	// ToolDir is where the suite keeps its guest files (winluks.exe, test tools, logs).
	ToolDir string
}

// GuestToolDir is the default ToolDir.
const GuestToolDir = `C:\winluks`

// NewGuest returns a session for user.
func NewGuest(m *Machine, user, password string) *Guest {
	return &Guest{m: m, client: winrm.New("http://127.0.0.1:5985/wsman", user, password), User: user, ToolDir: GuestToolDir}
}

// As returns a session of another user (a standard user, for access checks).
func (g *Guest) As(user, password string) *Guest { return NewGuest(g.m, user, password) }

// PSResult is a finished PowerShell script.
type PSResult = winrm.PSResult

// PS runs a PowerShell script; an error means it couldn't run or didn't finish in time.
// A zero timeout means ten minutes.
func (g *Guest) PS(script string, timeout time.Duration) (PSResult, error) {
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	return g.client.PowerShell(script, timeout)
}

// MustPS runs a script and fails unless it exits with 0; returns its output.
func (g *Guest) MustPS(script string, timeout time.Duration) (string, error) {
	r, err := g.PS(script, timeout)
	if err != nil {
		return r.Stdout, err
	}
	if r.Code != 0 {
		return r.Stdout, fmt.Errorf("PowerShell failed (%d):\n%s\n--- stdout ---\n%s\n--- stderr ---\n%s", r.Code,
			head(script, 3000), tail(r.Stdout, 4000), tail(r.Stderr, 4000))
	}
	return r.Stdout, nil
}

// Out runs a script and returns its output (empty on failure; for queries whose absence of
// output is an answer).
func (g *Guest) Out(script string, timeout time.Duration) string {
	r, _ := g.PS(script, timeout)
	return r.Stdout
}

// Wait waits until WinRM answers.
func (g *Guest) Wait(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		r, err := g.PS("Write-Output WINRM_OK", 15*time.Second)
		if err == nil && r.Code == 0 && strings.Contains(r.Stdout, "WINRM_OK") {
			return true
		}
		time.Sleep(3 * time.Second)
	}
	return false
}

// Quote makes s a single-quoted PowerShell string literal.
func Quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func encodedCommand(script string) string { return winrm.EncodedCommand(script) }

// WinluksOpts are options of a winluks.exe run.
type WinluksOpts struct {
	Passphrase *string           // piped on stdin (one line)
	Env        map[string]string // environment variables
	Timeout    time.Duration
}

var rcLine = regexp.MustCompile(`WINLUKS_RC=(-?\d+)\s*`)

// Winluks runs winluks.exe with args; returns its exit code and output (stdout and stderr).
func (g *Guest) Winluks(args string, o WinluksOpts) (int, string, error) {
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Minute
	}
	var b strings.Builder
	for k, v := range o.Env {
		fmt.Fprintf(&b, "$env:%s = %s\n", k, Quote(v))
	}
	b.WriteString("[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false\n")
	exe := Quote(g.ToolDir + `\winluks.exe`)
	if o.Passphrase != nil {
		// PowerShell 5.1 pipes to native programs in ASCII unless told otherwise
		b.WriteString("$OutputEncoding = New-Object System.Text.UTF8Encoding $false\n")
		fmt.Fprintf(&b, "$p = %s\n$out = $p | & %s %s 2>&1\n", Quote(*o.Passphrase), exe, args)
	} else {
		fmt.Fprintf(&b, "$out = & %s %s 2>&1\n", exe, args)
	}
	b.WriteString("$rc = $LASTEXITCODE\n$out | ForEach-Object { \"$_\" }\nWrite-Output \"WINLUKS_RC=$rc\"\n")
	r, err := g.PS(b.String(), o.Timeout)
	if err != nil {
		return -1, r.Stdout, err
	}
	rc := -1
	if m := rcLine.FindStringSubmatch(r.Stdout); m != nil {
		rc, _ = strconv.Atoi(m[1])
	}
	return rc, rcLine.ReplaceAllString(r.Stdout, ""), nil
}

// Spawn starts a process that outlives the WinRM shell (WinRM kills its own children when
// the shell closes); returns its PID.
func (g *Guest) Spawn(cmdline string) (int, error) {
	r, err := g.PS(fmt.Sprintf("$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=%s}\n"+
		"Write-Output (\"PID=\" + $r.ProcessId + \" RV=\" + $r.ReturnValue)", Quote(cmdline)), time.Minute)
	if err != nil {
		return 0, err
	}
	m := regexp.MustCompile(`PID=(\d+) RV=0`).FindStringSubmatch(r.Stdout)
	if m == nil {
		return 0, fmt.Errorf("spawning %s failed: %s %s", cmdline, r.Stdout, r.Stderr)
	}
	return strconv.Atoi(m[1])
}

// RunInteractive runs a command elevated on the interactive desktop (session 1, the
// logged-on administrator), as a user would. With wait it returns the exit code.
func (g *Guest) RunInteractive(cmdline string, wait bool, timeout time.Duration) (int, error) {
	r, err := g.PS("$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c ' + "+Quote(cmdline)+")\n"+
		"$p = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest\n"+
		"Register-ScheduledTask -TaskName wlinteractive -Action $a -Principal $p -Force | Out-Null\n"+
		"Start-ScheduledTask -TaskName wlinteractive", 2*time.Minute)
	if err != nil {
		return 0, err
	}
	if r.Code != 0 {
		return 0, fmt.Errorf("couldn't start %s interactively: %s", cmdline, r.Stderr)
	}
	if !wait {
		return 0, nil
	}
	state := regexp.MustCompile(`STATE=(\w+) RESULT=(-?\d+)`)
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); {
		time.Sleep(2 * time.Second)
		out := g.Out("$t = Get-ScheduledTask -TaskName wlinteractive; $i = $t | Get-ScheduledTaskInfo; "+
			"\"STATE=$($t.State) RESULT=$($i.LastTaskResult)\"", time.Minute)
		if m := state.FindStringSubmatch(out); m != nil && m[1] != "Running" {
			return strconv.Atoi(m[2])
		}
	}
	return 0, fmt.Errorf("%s didn't finish on the desktop", cmdline)
}

// Kill ends a process.
func (g *Guest) Kill(pid int) {
	// with its children: Spawn's command lines run tools under cmd.exe
	_, _ = g.PS(fmt.Sprintf("taskkill.exe /PID %d /T /F 2>&1 | Out-Null", pid), time.Minute)
}

// Alive reports whether a process runs.
func (g *Guest) Alive(pid int) bool {
	return strings.Contains(g.Out(fmt.Sprintf("if (Get-Process -Id %d -ErrorAction SilentlyContinue) { 'ALIVE' }", pid), time.Minute), "ALIVE")
}

// HoldOpen starts a process that holds a file open (sharing read/write); returns its PID.
func (g *Guest) HoldOpen(path string, d time.Duration) (int, error) {
	// a failed open ends the process (by default PowerShell would go on to the sleep); .NET
	// Framework's File.Open refuses device paths: raw volumes are held with blktest hold
	pid, err := g.Spawn(fmt.Sprintf(`powershell -NoProfile -WindowStyle Hidden -Command "try { $f=[IO.File]::Open('%s','OpenOrCreate','ReadWrite','ReadWrite') } catch { exit 3 }; Start-Sleep %d"`,
		path, int(d.Seconds())))
	if err != nil {
		return 0, err
	}
	for i := 0; i < 30; i++ {
		out := strings.TrimSpace(g.Out(fmt.Sprintf("(Get-Process -Id %d -ErrorAction SilentlyContinue).HandleCount", pid), time.Minute))
		if _, err := strconv.Atoi(out); err == nil && out != "" {
			time.Sleep(3 * time.Second) // give it time to open the file
			if !g.Alive(pid) {
				return 0, fmt.Errorf("couldn't open %s to hold it", path)
			}
			return pid, nil
		}
		time.Sleep(time.Second)
	}
	return 0, fmt.Errorf("the process holding %s didn't start", path)
}

// Text returns a guest text file's content ("" if it doesn't exist).
func (g *Guest) Text(path string) string {
	return g.Out("Get-Content -Raw -LiteralPath "+Quote(path)+" -ErrorAction SilentlyContinue", 2*time.Minute)
}

// SHA256 hashes a guest file (opened sharing everything, so files in use can be hashed).
func (g *Guest) SHA256(path string) (string, error) {
	r, err := g.PS(fmt.Sprintf("$f = [IO.File]::Open(%s, 'Open', 'Read', 'ReadWrite, Delete')\n", Quote(path))+
		"try { $h = [Security.Cryptography.SHA256]::Create().ComputeHash($f); -join ($h | ForEach-Object { $_.ToString('x2') }) }"+
		" finally { $f.Close() }", 10*time.Minute)
	if err != nil {
		return "", err
	}
	if r.Code != 0 {
		return "", fmt.Errorf("hashing %s failed: %s", path, r.Stderr)
	}
	return strings.TrimSpace(r.Stdout), nil
}

// TreeHashes hashes every file under a guest directory: relative slash path -> sha256.
func (g *Guest) TreeHashes(root string) (map[string]string, error) {
	r, err := g.PS("$root = (Resolve-Path -LiteralPath "+Quote(root)+").ProviderPath.TrimEnd('\\')\n"+
		"Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object { $_.FullName -notlike '*System Volume Information*' -and $_.FullName -notlike '*$RECYCLE.BIN*' } | ForEach-Object {\n"+
		"  $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash\n"+
		"  $rel = $_.FullName.Substring($root.Length + 1).Replace('\\', '/')\n"+
		"  Write-Output (\"H \" + $h + \" \" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($rel)))\n"+
		"}", time.Hour)
	if err != nil {
		return nil, err
	}
	res := map[string]string{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		p := strings.Fields(line)
		if len(p) == 3 && p[0] == "H" {
			name, err := base64.StdEncoding.DecodeString(p[2])
			if err == nil {
				res[string(name)] = strings.ToLower(p[1])
			}
		}
	}
	if r.Code != 0 {
		return res, fmt.Errorf("hashing %s failed: %s", root, r.Stderr)
	}
	return res, nil
}

// WaitDisk waits for a disk with the serial number to show up; returns its disk number.
func (g *Guest) WaitDisk(serial string, timeout time.Duration) (int, error) {
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		out := strings.TrimSpace(g.Out(fmt.Sprintf("(Get-Disk | Where-Object { $_.SerialNumber -like '*%s*' } | Select-Object -First 1).Number", serial), time.Minute))
		if n, err := strconv.Atoi(out); err == nil {
			return n, nil
		}
	}
	return 0, fmt.Errorf("disk %s didn't appear in the guest", serial)
}

// WaitDiskGone waits for a disk to disappear.
func (g *Guest) WaitDiskGone(serial string, timeout time.Duration) {
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		if strings.TrimSpace(g.Out(fmt.Sprintf("(Get-Disk | Where-Object { $_.SerialNumber -like '*%s*' }).Number", serial), time.Minute)) == "" {
			return
		}
	}
}

// EnableWriteCache: Windows turns the device write cache off on USB disks ("quick
// removal"). This sets the "better performance" policy for the disk and restarts it, so
// writes really sit in the (volatile-cache) disk's cache until flushed.
func (g *Guest) EnableWriteCache(serial string) error {
	r, err := g.PS(fmt.Sprintf("$d = Get-PnpDevice -Class DiskDrive -PresentOnly | Where-Object { $_.InstanceId -like '*%s*' } | Select-Object -First 1\n", serial)+
		"if (-not $d) { throw 'disk not found' }\n"+
		"$k = 'HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\' + $d.InstanceId + '\\Device Parameters\\Disk'\n"+
		"New-Item -Path $k -Force | Out-Null\n"+
		"Set-ItemProperty -Path $k -Name UserWriteCacheSetting -Value 1 -Type DWord\n"+
		"Set-ItemProperty -Path $k -Name CacheIsPowerProtected -Value 0 -Type DWord\n"+
		"pnputil /restart-device \"$($d.InstanceId)\" | Out-Null\n"+
		"Start-Sleep 3\n"+
		fmt.Sprintf("Get-PhysicalDisk | Where-Object SerialNumber -like '*%s*' | Get-StorageAdvancedProperty | ", serial)+
		"ForEach-Object { 'CACHE=' + $_.IsDeviceCacheEnabled }", 2*time.Minute)
	if err != nil {
		return err
	}
	if !strings.Contains(r.Stdout, "CACHE=True") {
		return fmt.Errorf("couldn't enable the write cache on %s: %s %s", serial, r.Stdout, r.Stderr)
	}
	return nil
}

// Bugchecks lists crash dumps (minidumps, MEMORY.DMP) in the guest.
func (g *Guest) Bugchecks() []string {
	out := g.Out("Get-ChildItem C:\\Windows\\Minidump\\*.dmp, C:\\Windows\\MEMORY.DMP -ErrorAction SilentlyContinue | "+
		"ForEach-Object { $_.FullName + ' ' + $_.LastWriteTime.ToString('s') }", time.Minute)
	var res []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			res = append(res, l)
		}
	}
	return res
}

// AnalyzeDump runs the debugger's !analyze on a crash dump.
func (g *Guest) AnalyzeDump(path string) string {
	cdb := `C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe`
	return g.Out(fmt.Sprintf("& '%s' -z '%s' -c '!analyze -v; q' 2>&1 | Select-Object -Last 120", cdb, path), 15*time.Minute)
}

func head(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
