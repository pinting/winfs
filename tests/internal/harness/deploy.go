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
	for _, dir := range []string{filepath.Join(e.Root, "luks", "dist"), filepath.Join(e.Root, "build", "guest")} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("%s: %w (run make build)", dir, err)
		}
		for _, x := range ents {
			if strings.HasSuffix(x.Name(), ".exe") || strings.HasSuffix(x.Name(), ".sys") {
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
		"'C:\\Windows\\System32\\drivers\\winluks.sys' -ExclusionProcess 'winluks.exe','blktest.exe','fsx.exe','ejector.exe' "+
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
	return out, nil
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
