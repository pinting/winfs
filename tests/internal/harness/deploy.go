// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package harness

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"winvol.test/internal/hostexec"
	"winvol.test/internal/vm"
)

// Build outputs the suite deploys: the product, then the guest test tools.
func (e *Env) distFiles() ([]string, error) {
	var files []string
	for _, dir := range []string{filepath.Join(e.Root, "luks", "dist"), filepath.Join(e.Root, "ext4", "dist"), filepath.Join(e.Root, "build", "guest")} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("%s: %w (run make build)", dir, err)
		}
		for _, x := range ents {
			if strings.HasSuffix(x.Name(), ".exe") || strings.HasSuffix(x.Name(), ".sys") || strings.HasSuffix(x.Name(), ".inf") {
				files = append(files, filepath.Join(dir, x.Name()))
			}
		}
	}
	sort.Strings(files)
	return files, nil
}

// Deploy copies the current build into the guest and (re)installs the driver.
func (e *Env) Deploy() (string, error) {
	g := e.VM.Guest
	files, err := e.distFiles()
	if err != nil {
		return "", err
	}
	// Defender's machine-learning heuristics take freshly built binaries without reputation
	// for malware (blktest.exe and winluks.sys as Trojan:Win32/Bearfoos.A!ml) and delete them
	// mid-run. Only the tool folders, the installed driver and our processes are excluded;
	// the volumes under test stay scanned (IfsTest's Virus group relies on that).
	_, _ = g.PS("Add-MpPreference -ExclusionPath 'C:\\winluks','C:\\fstests','C:\\ifstest','C:\\hlkstorage',"+
		"'C:\\Windows\\System32\\drivers\\winluks.sys','C:\\Windows\\System32\\drivers\\winext4.sys' "+
		"-ExclusionProcess 'winluks.exe','blktest.exe','fsx.exe','ejector.exe','e4diag.exe' "+
		"-ErrorAction SilentlyContinue; Remove-MpThreat -ErrorAction SilentlyContinue", 2*time.Minute)
	if err := g.Push(g.ToolDir, files...); err != nil {
		return "", err
	}
	_, _, _ = g.Winluks("close --all --force", vm.WinluksOpts{Timeout: 2 * time.Minute})
	_, _, _ = g.Winluks("uninstall", vm.WinluksOpts{Timeout: 2 * time.Minute})
	rc, out, err := g.Winluks("install", vm.WinluksOpts{Timeout: 2 * time.Minute})
	if err != nil {
		return "", err
	}
	if rc != 0 || !strings.Contains(out, "self-test passed") {
		return "", fmt.Errorf("driver install failed: %s", out)
	}
	ext4, err := e.deployExt4()
	if err != nil {
		return "", err
	}
	return out + ext4, nil
}

// deployExt4 installs WinExt4 with its INF if its service is missing and replaces the
// driver file if it changed. A file system driver can't be unloaded: the guest restarts
// when the running driver isn't the new one.
func (e *Env) deployExt4() (string, error) {
	g := e.VM.Guest
	if _, err := os.Stat(filepath.Join(e.Root, "ext4", "dist", "winext4.sys")); err != nil {
		return "", nil // not built
	}
	r, err := g.PS(fmt.Sprintf(`$new = '%[1]s\winext4.sys'; $dst = "$env:SystemRoot\System32\drivers\winext4.sys"
$reboot = $false
if (-not (Get-Service winext4 -ErrorAction SilentlyContinue)) {
  Start-Process -Wait rundll32.exe -ArgumentList 'setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 %[1]s\winext4.inf'
  if (-not (Get-Service winext4 -ErrorAction SilentlyContinue)) { throw 'installing winext4.inf made no service' }
  $reboot = $true
}
if ((Get-FileHash $new).Hash -ne (Get-FileHash $dst -ErrorAction SilentlyContinue).Hash) {
  if (Test-Path $dst) { Move-Item -Force $dst ('%[1]s\winext4-old-' + [guid]::NewGuid() + '.sys.del') }
  Copy-Item $new $dst
  $reboot = $true
}
if ((Get-Service winext4).Status -ne 'Running') { $reboot = $true }
"REBOOT=$reboot"`, g.ToolDir), 5*time.Minute)
	if err != nil {
		return "", err
	}
	if r.Code != 0 {
		return "", fmt.Errorf("installing WinExt4: %s", r.Stderr)
	}
	msg := "WinExt4: the driver is current\n"
	if strings.Contains(r.Stdout, "REBOOT=True") {
		if err := e.VM.Reboot(15 * time.Minute); err != nil {
			return "", fmt.Errorf("restarting the guest for WinExt4: %w", err)
		}
		msg = "WinExt4: installed, guest restarted\n"
	}
	st, err := g.PS(g.ToolDir+`\e4diag.exe stats; "RC=$LASTEXITCODE"`, time.Minute)
	if err != nil {
		return "", err
	}
	if !strings.Contains(st.Stdout, "RC=0") || !strings.Contains(st.Stdout, "self_test_failures=0") {
		return "", fmt.Errorf("WinExt4 isn't running after its installation: %s %s", st.Stdout, st.Stderr)
	}
	return msg, nil
}

// FetchSuite makes sure a third-party suite is downloaded (marker: a file it provides,
// relative to build/), running its fetch script from tests/thirdparty if not.
func (c *Ctx) FetchSuite(script, marker string) string {
	path := filepath.Join(c.Root, "build", marker)
	if _, err := os.Stat(path); err == nil {
		return path
	}
	r, err := hostexec.Run(nil, 2*time.Hour, filepath.Join(c.Root, "tests", "thirdparty", script))
	c.Must(err, "%s", script)
	c.Expect(r.Code == 0, "%s failed (it downloads the suite):\n%s", script, r.Output())
	return path
}
