// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/luks"
	"winvol.test/internal/report"
)

func init() {
	harness.Register(harness.Test{ID: "F16", Name: "diskio", Layer: harness.LayerFS, Run: diskio, Plain: true,
		Title: "HLK DiskIO (the engine of the HLK's Disk Stress and Disk Verification jobs; it takes only PnP disks or " +
			"shares, so through a loopback SMB share): alternating-pattern, random and sequential write-and-verify at 64 KiB " +
			"QD8 and 4 KiB QD32; no data corruption; chkdsk and the host find the file system consistent"})
}

const hlkGuest = `C:\hlkstorage`

// apv: alternating patterns 0xAA/0x55 written and verified; xv: random write and verify; sv:
// sequential write and verify. bfs (butterfly seeks) verifies nothing and doesn't end, but
// without it DiskIO 2.2.2098 makes an empty test case and moves no data: it runs last and is
// stopped when it starts. /t is per scenario.
const (
	diskioScenarios = "apv;xv;sv;bfs"
	diskioSeconds   = 120
)

var (
	diskioFailRE  = regexp.MustCompile(`(?mi)^.*(?:Result: Fail|Data corruption|mismatch|Unhandled Exception).*$`)
	diskioMovedRE = regexp.MustCompile(`(\d+) bytes transfered`)
	diskioBwRE    = regexp.MustCompile(`Bandwidth: ([\d.]+) MB/s`)
)

func diskio(c *harness.Ctx) {
	bin := c.FetchSuite("fetch-hlk-storage.sh", "hlk-storage/bin/WTTlogcm.dll")
	c.Must(c.G.PushTree(filepath.Dir(bin), hlkGuest), "pushing DiskIO")
	v := c.NewVolume(harness.VolumeSpec{ID: "f16", Size: 1536 * MiB, NVMe: true, Format: luks.LUKS2("aes-xts-plain64", 512, 512), Label: "DISKIO"})
	dumps := c.Bugchecks()
	c.MustPS(fmt.Sprintf("$ErrorActionPreference = 'Stop'; Remove-SmbShare -Name wldiskio -Force -ErrorAction SilentlyContinue; "+
		"New-Item -ItemType Directory -Force %s | Out-Null; New-SmbShare -Name wldiskio -Path %s -FullAccess Everyone | Out-Null",
		v.Path("dio"), v.Path("dio")), 5*time.Minute)
	var problems []string
	for i, args := range []string{"/b 64KB /q 8", "/b 4KB /q 32"} {
		outf := fmt.Sprintf(`%s\diskio_%d.txt`, hlkGuest, i)
		_, err := c.G.RunInteractive(fmt.Sprintf(`cd /d %s && DiskIO.exe /d \\localhost\wldiskio\ %s /t %d /c %s > %s 2>&1`,
			hlkGuest, args, diskioSeconds, diskioScenarios, outf), false, time.Minute)
		c.Must(err, "starting DiskIO")
		var out string
		for deadline := time.Now().Add(3*diskioSeconds*time.Second + 15*time.Minute); time.Now().Before(deadline); {
			time.Sleep(10 * time.Second)
			out = c.Text(outf)
			if strings.Contains(out, "Start Test: Butterfly") || strings.Contains(out, "Results:") || strings.Contains(out, "Unhandled Exception") {
				break
			}
		}
		c.PS("Stop-Process -Name DiskIO -Force -ErrorAction SilentlyContinue", time.Minute)
		how := "ended"
		if strings.Contains(out, "Start Test: Butterfly") {
			how = "stopped at the butterfly seeks"
		}
		out = c.Text(outf)
		passed := strings.Count(out, "Result: Pass")
		failed := diskioFailRE.FindAllString(out, -1)
		var moved int64
		for _, m := range diskioMovedRE.FindAllStringSubmatch(out, -1) {
			n, _ := strconv.ParseInt(m[1], 10, 64)
			moved += n
		}
		var bws []string
		for _, m := range diskioBwRE.FindAllStringSubmatch(out, -1) {
			bws = append(bws, m[1])
		}
		c.Logf("DiskIO (%s, %s): %s, %d test step(s) passed, %d failure line(s), %d MiB moved; bandwidths (MB/s): %s",
			args, v.Stack, how, passed, len(failed), moved>>20, strings.Join(bws, ", "))
		if moved < 1<<30 {
			failed = append(failed, fmt.Sprintf("DiskIO moved only %d bytes", moved))
		}
		if len(failed) > 0 || passed < 5 {
			msg := fmt.Sprintf("%s: %d passed; %s", args, passed, strings.Join(failed[:min(10, len(failed))], " | "))
			if len(failed) == 0 {
				msg += "\n" + report.Tail(out, 2500)
			}
			problems = append(problems, msg)
		}
	}
	c.ExpectNoNewBugchecks(dumps)
	c.PS(fmt.Sprintf("Remove-SmbShare -Name wldiskio -Force; Get-ChildItem %s -ErrorAction SilentlyContinue | Remove-Item -Force", v.Path("dio")), 5*time.Minute)
	c.ExpectChkdsk(v.Letter)
	v.Unmount()
	v.Unplug()
	v.HostCheck()
	v.Done()
	c.Expect(len(problems) == 0, "DiskIO found problems:\n%s", strings.Join(problems, "\n"))
}
