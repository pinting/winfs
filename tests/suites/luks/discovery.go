// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"winvol.test/internal/fs"
	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/vm"
)

func init() {
	harness.Register(harness.Test{ID: "L1", Name: "discovery", Layer: harness.LayerLUKS, Run: discovery,
		Title: "discovery: list and dump on GPT, MBR and whole disks; open and close by every name form (UUID=, diskNpM, \\\\.\\PhysicalDriveN, letter, volume number)"})
}

func discovery(c *harness.Ctx) {
	type cont struct {
		ct   *luks.Container
		seed uint64
	}
	mk := func(name string, f luks.Format, size int64, i uint64) cont {
		seed := c.Seed*10 + i
		return cont{c.PatternContainer(name, f, size, seed), seed}
	}
	c1 := mk("l1_l2argon", luks.Default().WithKDF(luks.Argon2idSmall).WithExtra("--label", "WLDISC2"), 64*MiB, 1)
	c2 := mk("l1_l1essiv", luks.LUKS1("aes-cbc-essiv:sha256", 256, "sha1"), 32*MiB, 2)
	c3 := mk("l1_l2two", luks.LUKS2("aes-xts-plain64", 256, 512), 32*MiB, 3)
	second := c.Path("l1_second.txt")
	c.Must(os.WriteFile(second, []byte("second slot"), 0o644), "writing a key")
	c.Must(c3.ct.AddKey(second, luks.FastKDF...), "adding a key slot")
	c4 := mk("l1_l1whole", luks.LUKS1("aes-xts-plain64", 512, "sha512"), 32*MiB, 4)
	plain := c.Path("l1_plainntfs.img") // a partition that isn't LUKS
	c.Must(fs.NTFS{}.Mkfs(plain, 32*MiB, "PLAINNTFS", 512, nil), "making a plain partition")

	diskA := c.Path("l1_gpt.img")
	offA, err := image.GPTDisk(diskA, []image.Part{{Source: c1.ct.Path, Size: c1.ct.TotalSize(), GPT: "8300"},
		{Source: plain, Size: 32 * MiB, GPT: "0700"}, {Source: c2.ct.Path, Size: c2.ct.TotalSize(), GPT: "0700"}},
		c1.ct.TotalSize()+c2.ct.TotalSize()+36*MiB)
	c.Must(err, "making the GPT disk")
	diskB := c.Path("l1_mbr.img")
	offB, err := image.MBRDisk(diskB, []image.Part{{Source: c3.ct.Path, Size: c3.ct.TotalSize(), MBR: 0x83}}, c3.ct.TotalSize()+2*MiB, 512)
	c.Must(err, "making the MBR disk")
	c.Protect("c1 (GPT p1)", diskA, offA[0], luks.DataOffset)
	c.Protect("c2 (GPT p3)", diskA, offA[2], luks.DataOffset)
	c.Protect("c3 (MBR p1)", diskB, offB[0], luks.DataOffset)
	c.ProtectHeader(c4.ct)

	na := c.Attach("l1a", diskA, harness.DiskOpts{})
	nb := c.Attach("l1b", diskB, harness.DiskOpts{})
	nc := c.Attach("l1c", c4.ct.Path, harness.DiskOpts{})

	rc, out := c.Winluks("list", vm.WinluksOpts{})
	c.Expect(rc == 0, "list failed: %s", out)
	type row struct{ ver, uuid, rest string }
	rows := map[string]row{}
	re := regexp.MustCompile(`^(disk\d+(?:p\d+)?)\s+[\d.]+ \S+\s+(\S+)(?:\s+(\S+))?(?:\s+(.*))?$`)
	for _, l := range strings.Split(out, "\n") {
		if m := re.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			rows[m[1]] = row{m[2], m[3], m[4]}
		}
	}
	c.Logf("list: %v", rows)
	for _, w := range []struct {
		dev, ver string
		ct       *luks.Container
	}{{fmt.Sprintf("disk%dp1", na), "LUKS2", c1.ct}, {fmt.Sprintf("disk%dp3", na), "LUKS1", c2.ct},
		{fmt.Sprintf("disk%dp1", nb), "LUKS2", c3.ct}, {fmt.Sprintf("disk%d", nc), "LUKS1", c4.ct}} {
		r, ok := rows[w.dev]
		c.Expect(ok, "list doesn't show %s:\n%s", w.dev, out)
		c.Expect(r.ver == w.ver && r.uuid == w.ct.UUID, "list: %s is %v, expected %s %s", w.dev, r, w.ver, w.ct.UUID)
	}
	c.Expect(rows[fmt.Sprintf("disk%dp2", na)].ver == "-", "list: the plain NTFS partition isn't shown as non-LUKS: %v", rows[fmt.Sprintf("disk%dp2", na)])
	c.Expect(strings.Contains(rows[fmt.Sprintf("disk%dp1", na)].rest, `label "WLDISC2"`), "list doesn't show the LUKS2 label: %v", rows[fmt.Sprintf("disk%dp1", na)])

	// dump against cryptsetup's own view
	for _, w := range []struct {
		dev string
		ct  *luks.Container
	}{{fmt.Sprintf("disk%dp1", na), c1.ct}, {fmt.Sprintf("disk%dp3", na), c2.ct}, {fmt.Sprintf("disk%dp1", nb), c3.ct}} {
		rc, out := c.Winluks("dump "+w.dev, vm.WinluksOpts{})
		c.Expect(rc == 0, "dump %s failed: %s", w.dev, out)
		cs, err := w.ct.Dump()
		c.Must(err, "luksDump")
		c.Expect(strings.Contains(out, "UUID:           "+w.ct.UUID), "dump %s: wrong UUID:\n%s", w.dev, out)
		want := regexp.MustCompile(`(?:Cipher name|cipher):\s+(\S+)`).FindStringSubmatch(cs)[1]
		if m := regexp.MustCompile(`Cipher mode:\s+(\S+)`).FindStringSubmatch(cs); m != nil {
			want += "-" + m[1]
		}
		c.Expect(strings.Contains(out, "cipher:         "+want), "dump %s: cipher isn't %s:\n%s", w.dev, want, out)
		var nslots int
		if w.ct.IsLUKS1() {
			nslots = len(regexp.MustCompile(`Key Slot \d+: ENABLED`).FindAllString(cs, -1))
		} else {
			nslots = len(regexp.MustCompile(`(?m)^\s+\d+: luks2`).FindAllString(cs, -1))
		}
		got := len(regexp.MustCompile(`(?m)^\s+\d+: usable`).FindAllString(out, -1))
		c.Expect(got == nslots, "dump %s: %d key slots expected:\n%s\n%s", w.dev, nslots, out, cs)
	}
	_, out = c.Winluks(fmt.Sprintf("dump disk%dp1", na), vm.WinluksOpts{})
	c.Expect(strings.Contains(out, "argon2id") && strings.Contains(out, "label:          WLDISC2") && strings.Contains(out, "sector size:    4096"),
		"dump details:\n%s", out)

	// open by every name form, check the data, close by every name form
	letters := []string{c.Letter(), c.Letter(), c.Letter(), c.Letter()}
	opens := []struct {
		dev, pass string
		x         cont
	}{{"UUID=" + c1.ct.UUID, pw, c1}, {fmt.Sprintf("disk%dp3", na), pw, c2}, {fmt.Sprintf("disk%dp1", nb), "second slot", c3},
		{fmt.Sprintf(`\\.\PhysicalDrive%d`, nc), pw, c4}}
	for i, o := range opens {
		op := c.Open(o.dev, o.pass, "--letter "+letters[i])
		c.Expect(op.Letter == letters[i], "open %s: drive letter %q, asked for %s: %s", o.dev, op.Letter, letters[i], op.Output)
		checkPattern(c, o.dev, op.Volume, o.x.seed, o.x.ct.PayloadSize)
	}
	st := c.Status()
	c.Expect(strings.Count(st, "active") == 4, "status doesn't show 4 open volumes:\n%s", st)

	c.OpenFails(fmt.Sprintf("disk%dp2", na), pw, "", 3)            // not LUKS
	c.OpenFails(fmt.Sprintf("disk%dp1", na), pw, "--no-letter", 4) // already open (exclusively)

	c.Close(letters[0] + ":")
	c.Close("UUID=" + c2.ct.UUID)
	vols := regexp.MustCompile(`volume (\d+): active`).FindAllStringSubmatch(c.Status(), -1)
	c.Close(fmt.Sprintf("disk%dp1", nb))
	c.Close(vols[len(vols)-1][1])
	c.ExpectNoneOpen("volumes left open")
	for _, l := range letters {
		c.Expect(strings.Contains(c.PS("Test-Path "+l+":\\", 0).Stdout, "False"), "drive %s: still exists after close", l)
	}
}
