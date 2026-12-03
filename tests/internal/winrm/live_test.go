// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package winrm

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Against the test VM (WLTEST_VM=1): commands, PowerShell with stdin-fed scripts (big ones
// too), stderr and exit codes.
func TestLive(t *testing.T) {
	if os.Getenv("WLTEST_VM") == "" {
		t.Skip("set WLTEST_VM=1 with the test VM running")
	}
	c := New("http://127.0.0.1:5985/wsman", "admin", "KvmTest123!")
	o, err := c.Run("cmd", []string{"/c", "echo hi&& exit 3"}, nil, time.Minute)
	if err != nil || strings.TrimSpace(string(o.Stdout)) != "hi" || o.ExitCode != 3 {
		t.Fatalf("cmd: %+v %v", o, err)
	}
	r, err := c.PowerShell("'ünï ' + 'ok'; Write-Error 'bad thing'; exit 7", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// output is in the OEM code page (437): names that matter travel base64-encoded
	if !strings.Contains(r.Stdout, " ok") || !strings.Contains(r.Stderr, "bad thing") || r.Code != 7 {
		t.Fatalf("powershell: %+v", r)
	}
	big := strings.Repeat("x", 300000)
	r, err = c.PowerShell("$s = '"+big+"'; $s.Length", time.Minute)
	if err != nil || !strings.Contains(r.Stdout, "300000") {
		t.Fatalf("big script: %+v %v", r, err)
	}
}
