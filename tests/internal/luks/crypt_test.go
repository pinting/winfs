// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"testing"

	"winvol.test/internal/image"
	"winvol.test/internal/pattern"
)

// The host's own sector crypto (used to check what the driver wrote far out on volumes too
// big to decrypt whole) must agree with cryptsetup on every format the suite uses.
func TestCrypterAgreesWithCryptsetup(t *testing.T) {
	if _, err := exec.LookPath("cryptsetup"); err != nil {
		t.Skip("no cryptsetup")
	}
	formats := []Format{
		LUKS2("aes-xts-plain64", 512, 4096), LUKS2("aes-xts-plain64", 256, 512), LUKS2("aes-cbc-essiv:sha256", 256, 4096),
		LUKS2("aes-cbc-essiv:sha256", 192, 4096), LUKS2("aes-xts-plain", 512, 4096), LUKS2("aes-cbc-plain64", 128, 2048),
		LUKS1("aes-xts-plain64", 512, "sha512"), LUKS1("aes-cbc-essiv:sha256", 256, "sha256"), LUKS1("aes-cbc-plain", 256, "sha1"),
	}
	const size = 4 << 20
	for i, f := range formats {
		t.Run(f.String(), func(t *testing.T) {
			dir := t.TempDir()
			plain := filepath.Join(dir, "plain.img")
			seed := uint64(100 + i)
			if err := pattern.WriteImage(plain, size, seed); err != nil {
				t.Fatal(err)
			}
			c, err := Create("t", filepath.Join(dir, "c.luks"), []byte("pw"), f, size, plain)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range [][2]int64{{0, 64 << 10}, {1 << 20, 8 << 10}, {size - 16<<10, 16 << 10}} {
				got, err := c.DecryptRegion(r[0], r[1], "", 0)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, pattern.Uniform(seed, uint64(r[0]/512), int(r[1]/512), 0)) {
					t.Errorf("decrypting %d+%d disagrees with cryptsetup", r[0], r[1])
				}
			}
			// and the other way round: what the host encrypts, cryptsetup decrypts
			data := pattern.Uniform(seed, 2048, 32, 5)
			if err := c.EncryptRegion(1<<20, data); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "dec.img")
			if err := c.DecryptTo(out, "", 0); err != nil {
				t.Fatal(err)
			}
			got, err := image.ReadAt(out, 1<<20, int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Errorf("cryptsetup doesn't decrypt what the host encrypted")
			}
		})
	}
}
