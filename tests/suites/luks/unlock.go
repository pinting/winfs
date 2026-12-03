// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"winvol.test/internal/harness"
	"winvol.test/internal/image"
	"winvol.test/internal/luks"
	"winvol.test/internal/pattern"
	"winvol.test/internal/vm"
)

func init() {
	harness.Register(harness.Test{ID: "L2", Name: "unlock", Layer: harness.LayerLUKS, Run: unlock,
		Title: "unlocking: passphrases, key slots (Argon2id up to 4 GiB, Argon2i, PBKDF2), key files, unicode; unsupported and " +
			"damaged headers, the secondary header, detached headers (and on the wrong device), PARTUUID="})
}

// plainDisk plugs in a disk without encryption: NTFS on one MBR partition at letter (made
// by Windows). Returns the image.
func plainDisk(c *harness.Ctx, id string, size int64, letter string) string {
	img := c.Path(id + ".img")
	c.Must(image.Sparse(img, size), "making %s", id)
	n := c.Attach(id, img, harness.DiskOpts{})
	c.MustPS(fmt.Sprintf("Get-Disk -Number %d | Initialize-Disk -PartitionStyle MBR -PassThru | "+
		"New-Partition -UseMaximumSize -DriveLetter %s | Format-Volume -FileSystem NTFS -NewFileSystemLabel BASE -Confirm:$false | Out-Null",
		n, letter), 10*time.Minute)
	return img
}

func unlock(c *harness.Ctx) {
	const payload = 16 * MiB
	seed := c.Seed + 2
	base := c.PatternContainer("l2_base", luks.Default(), payload, seed)
	kf := c.Path("l2_keyfile.bin")
	c.Must(os.WriteFile(kf, pattern.Bytes(c.Seed, 77, 4096), 0o644), "writing the key file")
	uni := "pässwörd ünïcødé 日本語 🔑"
	slot2 := c.Path("l2_slot2.txt")
	c.Must(os.WriteFile(slot2, []byte(uni), 0o644), "writing a passphrase")
	c.Must(base.AddKey(kf, append([]string{"--new-keyfile-offset", "100", "--new-keyfile-size", "64"}, luks.FastKDF...)...), "adding the key file slot")
	c.Must(base.AddKey(slot2, luks.FastKDF...), "adding the unicode slot")
	// key slots with the KDFs and costs people use: slot 3 cryptsetup's default Argon2id
	// (1 GiB, 4 threads), slot 4 Argon2i, slot 5 PBKDF2-SHA512 with a million iterations,
	// slot 6 Argon2id at the format's maximum memory (4 GiB)
	kdfSlots := []struct {
		slot int
		what string
		args []string
	}{
		{3, "argon2id 1 GiB x4", []string{"--pbkdf", "argon2id", "--pbkdf-memory", "1048576", "--pbkdf-parallel", "4", "--pbkdf-force-iterations", "4"}},
		{4, "argon2i 256 MiB x1", []string{"--pbkdf", "argon2i", "--pbkdf-memory", "262144", "--pbkdf-parallel", "1", "--pbkdf-force-iterations", "6"}},
		{5, "pbkdf2-sha512 1M", []string{"--pbkdf", "pbkdf2", "--hash", "sha512", "--pbkdf-force-iterations", "1000000"}},
		{6, "argon2id 4 GiB x4", []string{"--pbkdf", "argon2id", "--pbkdf-memory", "4194304", "--pbkdf-parallel", "4", "--pbkdf-force-iterations", "4"}},
	}
	for _, k := range kdfSlots {
		f := c.Path(fmt.Sprintf("l2_kdf%d.txt", k.slot))
		c.Must(os.WriteFile(f, []byte(fmt.Sprintf("kdf slot %d passphrase", k.slot)), 0o644), "writing a passphrase")
		c.Must(base.AddKey(f, append([]string{"--new-key-slot", strconv.Itoa(k.slot)}, k.args...)...), "adding key slot %d", k.slot)
	}
	hdrBackup := c.Path("l2_header.img")
	c.Must(base.HeaderBackup(hdrBackup), "backing up the header")
	hdrSize, err := luks.HeaderSize(base.Path)
	c.Must(err, "reading the header size")

	type variant struct {
		name string
		edit func(p string) error
	}
	variants := []variant{
		{"good", func(string) error { return nil }},
		{"reencrypt", func(p string) error {
			return luks.Cryptsetup([]byte(pw), append(append([]string{"reencrypt", "--init-only", "--key-slot", "0"}, luks.FastKDF...), "--key-file", "-", p)...)
		}},
		{"serpent", func(p string) error {
			return luks.RewriteJSON(p, func(md map[string]any) { luks.Obj(md, "segments", "0")["encryption"] = "serpent-xts-plain64" })
		}},
		{"integrity", func(p string) error {
			return luks.RewriteJSON(p, func(md map[string]any) {
				luks.Obj(md, "segments", "0")["integrity"] = map[string]any{"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none"}
			})
		}},
		{"future", func(p string) error {
			return luks.RewriteJSON(p, func(md map[string]any) {
				luks.Obj(md, "config")["requirements"] = map[string]any{"mandatory": []any{"future-feature"}}
			})
		}},
		{"badprimary", func(p string) error { return luks.Corrupt(p, 0, 8) }},
		{"badboth", func(p string) error {
			if err := luks.Corrupt(p, 0, 8); err != nil {
				return err
			}
			return luks.Corrupt(p, hdrSize, 8)
		}},
		{"wiped", func(p string) error { return luks.Wipe(p, 0, luks.DataOffset) }},
	}
	var parts []image.Part
	for _, v := range variants {
		p := c.Path("l2_" + v.name + ".luks")
		c.Must(image.CopyRegion(base.Path, 0, p, 0, base.TotalSize(), true), "copying the container")
		c.Must(v.edit(p), "making the %s variant", v.name)
		parts = append(parts, image.Part{Source: p, Size: base.TotalSize(), GPT: "8300"})
	}
	disk := c.Path("l2_gpt.img")
	offs, err := image.GPTDisk(disk, parts, base.TotalSize()*int64(len(parts))+4*MiB)
	c.Must(err, "making the GPT disk")
	for i, v := range variants {
		c.Protect("l2 "+v.name, disk, offs[i], luks.DataOffset)
		_ = os.Remove(parts[i].Source)
	}
	nd := c.Attach("l2", disk, harness.DiskOpts{})
	c.Push(kf, hdrBackup)
	part := map[string]string{}
	for i, v := range variants {
		part[v.name] = fmt.Sprintf("disk%dp%d", nd, i+1)
	}
	good := part["good"]

	tp := func(dev string, pass *string, args string, want int, why string) string {
		rc, out := c.Winluks("open "+dev+" --test-passphrase "+args, vm.WinluksOpts{Passphrase: pass})
		c.Expect(rc == want, "%s: exit code %d, expected %d:\n%s", why, rc, want, out)
		return out
	}
	p := harness.Pass
	tp(good, p("wrong passphrase"), "", 2, "wrong passphrase")
	tp(good, p(pw), "", 0, "right passphrase")
	tp(good, p(uni), "", 0, "unicode passphrase (UTF-8, as cryptsetup hashes it)")
	tp(good, p(uni), "--key-slot 0", 2, "unicode passphrase limited to slot 0")
	tp(good, p(pw), "--key-slot 2", 2, "slot 0's passphrase limited to slot 2")
	out := tp(good, p(uni), "--key-slot 2", 0, "unicode passphrase limited to its own slot")
	c.Expect(strings.Contains(out, "key slot 2"), "wrong slot reported: %s", out)
	kfg := c.Tool("l2_keyfile.bin")
	out = tp(good, nil, "--key-file "+kfg+" --keyfile-offset 100 --keyfile-size 64", 0, "key file with offset and size")
	c.Expect(strings.Contains(out, "key slot 1"), "the key file opened the wrong slot: %s", out)
	tp(good, nil, "--key-file "+kfg+" --keyfile-offset 99 --keyfile-size 64", 2, "key file at the wrong offset")
	tp(good, nil, "--key-file "+kfg+" --keyfile-offset 100 --keyfile-size 63", 2, "key file one byte short")
	tp(good, nil, "--key-file "+kfg, 2, "whole key file")
	for _, k := range kdfSlots {
		t0 := time.Now()
		out := tp(good, p(fmt.Sprintf("kdf slot %d passphrase", k.slot)), "", 0, k.what+" slot (all slots searched)")
		c.Expect(strings.Contains(out, fmt.Sprintf("key slot %d", k.slot)), "%s: wrong slot reported: %s", k.what, out)
		c.Logf("%s: unlocked slot %d in %.1f s", k.what, k.slot, time.Since(t0).Seconds())
	}
	tp(good, p("kdf slot 6 passphrase"), "--key-slot 3", 2, "slot 6's passphrase limited to slot 3")

	for _, r := range []struct{ name, why string }{{"reencrypt", "reencryption in progress"}, {"serpent", "serpent cipher"},
		{"integrity", "dm-integrity"}, {"future", "unknown mandatory requirement"}, {"badboth", "both headers damaged"}, {"wiped", "no header"}} {
		out := c.OpenFails(part[r.name], pw, "--no-letter", 3)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		c.Logf("%s: refused: %s", r.why, strings.TrimSpace(lines[len(lines)-1]))
	}

	// the right data through each way in: the good header, the secondary header alone (the
	// driver must look for it at the secondary offset), a detached header (the device's own
	// header area is zeroes)
	for _, w := range []struct{ dev, args, what string }{
		{good, "", "the header"},
		{part["badprimary"], "", "the secondary header"},
		{part["wiped"], "--header " + c.Tool("l2_header.img"), "a detached header"},
	} {
		o := c.Open(w.dev, pw, "--no-letter "+w.args)
		checkPattern(c, "opened through "+w.what, o.Volume, seed, payload)
		if strings.Contains(w.what, "detached") {
			c.Expect(strings.Contains(c.Status(), "detached-header"), "status doesn't show the detached header")
		}
		c.Close(strconv.Itoa(o.Volume))
	}

	// a detached header pointed at the wrong device (disk numbers shift when disks come and
	// go): one with a file system or a partition table is refused, by the CLI and by the
	// driver (CLI check skipped), and nothing on it changes
	plain := plainDisk(c, "l2plain", 64*MiB, c.Letter())
	np := c.DiskNumber("l2plain")
	before, err := image.FileSHA256(plain)
	c.Must(err, "hashing the plain disk")
	for _, w := range []struct{ dev, what string }{{fmt.Sprintf("disk%dp1", np), "an NTFS partition"}, {fmt.Sprintf("disk%d", np), "a partitioned whole disk"}} {
		args := "open " + w.dev + " --header " + c.Tool("l2_header.img") + " --no-letter"
		rc, out := c.Winluks(args, vm.WinluksOpts{Passphrase: p(pw)})
		c.Expect(rc == 3 && strings.Contains(out, "not the data of this container"), "detached header on %s: exit code %d:\n%s", w.what, rc, out)
		if strings.HasSuffix(w.dev, "p1") {
			c.Logf("detached header on %s: refused by the CLI", w.what)
			continue // mounted: the driver's exclusive open would fail as busy before its own check
		}
		rc, out = c.Winluks(args, vm.WinluksOpts{Passphrase: p(pw), Env: map[string]string{"WINLUKS_TEST_SKIP_DEVICE_CHECK": "1"}})
		c.Expect(rc != 0 && strings.Contains(out, "partition table, a file system or another container"),
			"the driver opened %s with a detached header: exit code %d:\n%s", w.what, rc, out)
		c.Logf("detached header on %s: refused by the CLI and by the driver", w.what)
	}
	c.ExpectNoneOpen("a refused open left a volume behind")
	c.Detach("l2plain")
	after, err := image.FileSHA256(plain)
	c.Must(err, "hashing the plain disk")
	c.Expect(after == before, "a refused open changed the disk")
	_ = os.Remove(plain)

	// PARTUUID=: the GPT partition's own GUID, stable when disk numbers change
	out = c.MustPS(fmt.Sprintf("(Get-Partition -DiskNumber %d -PartitionNumber 1).Guid", nd), 2*time.Minute)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	guid := strings.Trim(strings.TrimSpace(lines[len(lines)-1]), "{}")
	o := c.Open("PARTUUID="+guid, pw, "--no-letter")
	checkPattern(c, "opened by PARTUUID=", o.Volume, seed, payload)
	c.Close(strconv.Itoa(o.Volume))
	rc, out := c.Winluks("open PARTUUID=01234567-89ab-cdef-0123-456789abcdef --no-letter", vm.WinluksOpts{Passphrase: p(pw)})
	c.Expect(rc != 0, "open by an unknown PARTUUID: exit code %d", rc)

	rc, _ = c.Winluks("open", vm.WinluksOpts{})
	c.Expect(rc == 1, "open without a device: exit code %d, expected 1", rc)
	rc, _ = c.Winluks("open diskX9 --bogus", vm.WinluksOpts{})
	c.Expect(rc == 1, "unknown option: exit code %d, expected 1", rc)
	rc, _ = c.Winluks("open disk999", vm.WinluksOpts{Passphrase: p(pw)})
	c.Expect(rc != 0, "a nonexistent disk opened")
}
