// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package harness

import (
	"fmt"
	"strings"
	"time"

	"winvol.test/internal/vm"
)

// stdUser is the unprivileged account the access tests use (made on demand).
const (
	stdUser = "wltest"
	stdPass = "WlTest-12345!"
)

// StandardUser makes the standard user (allowed in over WinRM) and returns its session.
func (c *Ctx) StandardUser() *vm.Guest {
	c.PS(fmt.Sprintf("net user %s '%s' /add /y 2>&1 | Out-Null; net localgroup 'Remote Management Users' %s /add 2>&1 | Out-Null",
		stdUser, stdPass, stdUser), 2*time.Minute)
	// WinRM's root SDDL in this VM only admits administrators: let Remote Management Users
	// in, as Enable-PSRemoting does
	c.PS(`$s = (Get-Item WSMan:\localhost\Service\RootSDDL).Value; `+
		`if ($s -notmatch ';;;RM\)') { Set-Item WSMan:\localhost\Service\RootSDDL -Value ($s -replace 'S:P', '(A;;GXGR;;;RM)S:P') -Force }`,
		2*time.Minute)
	c.Defer(func() { c.PS("net user "+stdUser+" /delete", time.Minute) })
	u := c.G.As(stdUser, stdPass)
	r, err := u.PS("whoami; ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"+
		".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)", 2*time.Minute)
	c.Must(err, "running as a standard user")
	c.Expect(strings.Contains(r.Stdout, stdUser) && strings.Contains(r.Stdout, "False"), "couldn't run as a standard user: %s %s", r.Stdout, r.Stderr)
	return u
}

// TryOpen opens a path as g for access (Read or ReadWrite) and reads 4 KiB; "OPENED" or "DENIED ...".
func (c *Ctx) TryOpen(g *vm.Guest, path, access string) string {
	r, err := g.PS(fmt.Sprintf("try { $f = [IO.File]::Open('%s', 'Open', '%s', 'ReadWrite'); $b = New-Object byte[] 4096; "+
		"[void]$f.Read($b, 0, 4096); $f.Close(); 'OPENED' } catch { 'DENIED ' + $_.Exception.Message }", path, access), 2*time.Minute)
	c.Must(err, "opening %s", path)
	return r.Stdout
}
