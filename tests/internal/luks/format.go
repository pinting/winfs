// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package luks makes and reads LUKS containers on the host. The oracle is independent of
// WinLUKS: payloads are encrypted and decrypted by cryptsetup itself (offline reencrypt,
// rootless), so a mistake shared by the driver and a home-grown encryptor (IV units, ESSIV,
// sector sizes) can't hide. For containers too big for that, Crypter decrypts regions with
// Go's AES, and is itself checked against cryptsetup first.
package luks

import (
	"strconv"
	"strings"
)

// KDF is a key slot's key derivation, as luksFormat/luksAddKey arguments.
type KDF []string

// Common KDFs.
var (
	// FastKDF keeps the suite quick: PBKDF2 with 1000 iterations.
	FastKDF = KDF{"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000"}
	// Argon2idSmall is a cheap Argon2id (64 MiB, 2 threads).
	Argon2idSmall = KDF{"--pbkdf", "argon2id", "--pbkdf-memory", "65536", "--pbkdf-force-iterations", "4", "--pbkdf-parallel", "2"}
)

// Format describes a container: what luksFormat is told.
type Format struct {
	Version int    // 1 or 2
	Cipher  string // aes-xts-plain64, aes-cbc-essiv:sha256, ...
	KeyBits int
	Sector  int    // LUKS2 encryption sector size (LUKS1: always 512)
	Hash    string // header/AF hash
	KDF     KDF    // LUKS2; nil: FastKDF
	Extra   []string
}

// LUKS2 is a LUKS2 format with the suite's fast KDF.
func LUKS2(cipher string, keyBits, sector int) Format {
	return Format{Version: 2, Cipher: cipher, KeyBits: keyBits, Sector: sector, Hash: "sha256"}
}

// LUKS1 is a LUKS1 format.
func LUKS1(cipher string, keyBits int, hash string) Format {
	return Format{Version: 1, Cipher: cipher, KeyBits: keyBits, Sector: 512, Hash: hash}
}

// Default is what most tests use: LUKS2, AES-XTS-512, 4096-byte sectors.
func Default() Format { return LUKS2("aes-xts-plain64", 512, 4096) }

// WithKDF returns the format with another KDF for its first key slot.
func (f Format) WithKDF(k KDF) Format { f.KDF = k; return f }

// WithExtra returns the format with more luksFormat arguments.
func (f Format) WithExtra(a ...string) Format {
	f.Extra = append(append([]string(nil), f.Extra...), a...)
	return f
}

// Args are luksFormat's arguments for this format.
func (f Format) Args() []string {
	if f.Version == 1 {
		return append([]string{"--type", "luks1", "--cipher", f.Cipher, "--key-size", strconv.Itoa(f.KeyBits), "--hash", f.Hash,
			"--pbkdf-force-iterations", "1000"}, f.Extra...)
	}
	kdf := f.KDF
	if kdf == nil {
		kdf = FastKDF
	}
	a := []string{"--type", "luks2", "--cipher", f.Cipher, "--key-size", strconv.Itoa(f.KeyBits), "--sector-size",
		strconv.Itoa(f.Sector), "--hash", f.Hash}
	return append(append(a, kdf...), f.Extra...)
}

// EncSector is the encryption sector size.
func (f Format) EncSector() int {
	if f.Version == 1 {
		return 512
	}
	return f.Sector
}

// PlainIVs reports whether the IVs are 32 bits ("plain"), repeating every 2 TiB.
func (f Format) PlainIVs() bool { return strings.HasSuffix(f.Cipher, "-plain") }

func (f Format) String() string {
	return "LUKS" + strconv.Itoa(f.Version) + " " + f.Cipher + "-" + strconv.Itoa(f.KeyBits) + "/" + strconv.Itoa(f.EncSector())
}
