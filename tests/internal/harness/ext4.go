// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package harness

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"winvol.test/internal/ext4img"
	"winvol.test/internal/report"
)

// WinExt4: its volume provider mounts ext4 volumes by itself; e4diag.exe (a guest tool)
// lists them, walks trees in e4walk's manifest format and reads the driver's counters
// and log.

// Ext4Volume is one of WinExt4's mounted volumes.
type Ext4Volume struct {
	GUID   string   // \\?\Volume{...}\
	Disk   int      // the disk under it (-1: unknown)
	Part   int      // its partition number (0: the whole disk)
	Paths  []string // drive letters (X:\) and mount points
	Serial string
	Label  string
}

var ext4VolLine = regexp.MustCompile(`^VOL (\S+) disk=(-?\d+) part=(-?\d+) paths=(\S*) serial=(\S+) label=(.*)$`)

// Ext4Volumes lists WinExt4's mounted volumes.
func (c *Ctx) Ext4Volumes() []Ext4Volume {
	r := c.PS(c.Tool("e4diag.exe")+" volumes", time.Minute)
	var out []Ext4Volume
	for _, l := range strings.Split(r.Stdout, "\n") {
		m := ext4VolLine.FindStringSubmatch(strings.TrimRight(l, "\r"))
		if m == nil {
			continue
		}
		v := Ext4Volume{GUID: m[1], Serial: m[5], Label: m[6]}
		v.Disk, _ = strconv.Atoi(m[2])
		v.Part, _ = strconv.Atoi(m[3])
		for _, p := range strings.Split(m[4], "|") {
			if p != "" {
				v.Paths = append(v.Paths, p)
			}
		}
		out = append(out, v)
	}
	return out
}

// WaitExt4Volume waits for WinExt4 to mount a volume on partition part of disk (0: the
// whole disk).
func (c *Ctx) WaitExt4Volume(disk, part int, timeout time.Duration) (Ext4Volume, bool) {
	for deadline := time.Now().Add(timeout); ; time.Sleep(time.Second) {
		for _, v := range c.Ext4Volumes() {
			if v.Disk == disk && v.Part == part {
				return v, true
			}
		}
		if time.Now().After(deadline) {
			return Ext4Volume{}, false
		}
	}
}

// Letter returns the volume's first drive letter ("" if none).
func (v Ext4Volume) Letter() string {
	for _, p := range v.Paths {
		if len(p) == 3 && p[1] == ':' {
			return p[:1]
		}
	}
	return ""
}

// OwnVolumeLetter waits for the volume the file system's driver mounts by itself on
// partition part of disk and moves it to letter (the driver picks the next free one, or
// the one the mount manager remembers for it).
func (c *Ctx) OwnVolumeLetter(disk, part int, letter string) Ext4Volume {
	v, ok := c.WaitExt4Volume(disk, part, 2*time.Minute)
	if !ok {
		c.Fatalf("WinExt4 mounted nothing on disk %d partition %d:\n%s", disk, part, c.Ext4Log())
	}
	var moved string
	if v.Letter() != letter {
		var script strings.Builder
		for _, p := range v.Paths {
			fmt.Fprintf(&script, "mountvol %s /D; \"delete %s: rc=$LASTEXITCODE\"\n", strings.TrimSuffix(p, `\`), p)
		}
		fmt.Fprintf(&script, "mountvol %s: '%s'; \"create %s: rc=$LASTEXITCODE\"\n", letter, v.GUID, letter)
		moved = c.PS(script.String(), time.Minute).Stdout
		v.Paths = []string{letter + `:\`}
	}
	r := c.PS(fmt.Sprintf("for ($i = 0; $i -lt 30 -and -not (Test-Path %[1]s:\\); $i++) { Start-Sleep 1 }\n"+
		"if (Test-Path %[1]s:\\) { 'READY' } else { & %[2]s volumes; mountvol | Select-Object -Last 12 }", letter, c.Tool("e4diag.exe")), 2*time.Minute)
	if !strings.Contains(r.Stdout, "READY") {
		c.Fatalf("no file system at %s: after moving the letter of disk %d partition %d:\n%s\n%s\n%s", letter, disk, part, moved, r.Stdout,
			report.Tail(c.Ext4Log(), 2000))
	}
	return v
}

// Ext4Log returns WinExt4's debug log since the last read.
func (c *Ctx) Ext4Log() string {
	return c.PS(c.Tool("e4diag.exe")+" log", time.Minute).Stdout
}

// Ext4Stats returns WinExt4's counters (nil if the driver isn't loaded).
func (c *Ctx) Ext4Stats() map[string]string {
	r := c.PS(c.Tool("e4diag.exe")+" stats; \"RC=$LASTEXITCODE\"", time.Minute)
	if !strings.Contains(r.Stdout, "RC=0") {
		return nil
	}
	st := map[string]string{}
	for _, l := range strings.Split(r.Stdout, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			st[k] = v
		}
	}
	return st
}

// Ext4Walk reads the tree under root through Windows (e4diag walk) in e4walk's manifest
// format: the same fields the core reads on the host.
func (c *Ctx) Ext4Walk(root string) ext4img.Tree {
	out := c.Tool("walk.txt")
	r := c.PS(fmt.Sprintf("cmd /c \"%s walk %s > %s 2> %s.err\"; \"RC=$LASTEXITCODE\"; Get-Content -Raw %[4]s.err",
		c.Tool("e4diag.exe"), root, out, out), time.Hour)
	c.Expect(strings.Contains(r.Stdout, "RC=0"), "e4diag walk %s: %s", root, strings.TrimSpace(r.Stdout))
	data, err := c.G.Fetch(out)
	c.Must(err, "fetching the walk of %s", root)
	t, err := ext4img.Parse(string(data))
	c.Must(err, "parsing the walk of %s", root)
	return t
}

// ext4Cleanup appends WinExt4's log to the driver log and checks that, with every test
// disk unplugged, nothing of the driver's is left: no mounted volume, no volume device,
// no pool allocation.
func (c *Ctx) ext4Cleanup() []string {
	if st := c.Ext4Stats(); st == nil {
		return nil
	}
	var problems []string
	var st map[string]string
	for i := 0; i < 30; i++ {
		st = c.Ext4Stats()
		if st["mounted"] == "0" && st["volume_devices"] == "0" && st["pool_allocations"] == "0" {
			break
		}
		if i == 15 {
			// cached pages of files of a removed volume keep its file objects (and so the
			// volume) until the memory manager lets go of them
			c.G.Out(purgeStandby, 2*time.Minute)
		}
		time.Sleep(time.Second)
	}
	log := c.Ext4Log()
	c.driverLog += "\n--- winext4 ---\n" + log
	if st["mounted"] != "0" || st["volume_devices"] != "0" || st["pool_allocations"] != "0" {
		problems = append(problems, fmt.Sprintf("WinExt4 still holds something with the test disks unplugged: %d mounted, %s volume devices, %s pool allocations (%s bytes)",
			atoi(st["mounted"]), st["volume_devices"], st["pool_allocations"], st["pool_bytes"]))
	}
	for _, l := range strings.Split(log, "\n") {
		if ext4LogProblems.MatchString(l) && !c.Ext4ExpectCorruption {
			problems = append(problems, "WinExt4 log: "+strings.TrimSpace(l))
		}
	}
	return problems
}

var ext4LogProblems = regexp.MustCompile(`(?i)corrupt|bugcheck|assert`)

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
