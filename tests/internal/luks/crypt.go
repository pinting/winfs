// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/xts"
)

// Crypter de- and encrypts payload regions with Go's AES (XTS from golang.org/x/crypto),
// for containers too big for cryptsetup's whole-payload decryption. The IV rules are
// dm-crypt's: the IV sector counts 512-byte units from the start of the payload (also with
// bigger encryption sectors); plain64 is that number, little-endian, in 16 bytes; plain
// truncates it to 32 bits; essiv:sha256 encrypts it with AES under SHA-256(volume key).
// Tests check it against cryptsetup before trusting it.
type Crypter struct {
	sector int
	iv     IVRule
	xts    *xts.Cipher  // XTS
	cbc    cipher.Block // CBC
}

// IVRule is how a sector's IV comes from its number.
type IVRule struct {
	Plain32 bool         // "plain": the number truncated to 32 bits
	ESSIV   cipher.Block // "essiv:sha256": the number encrypted under SHA-256(key)
}

// NewSectorCipher returns a crypter for a dm-crypt cipher spec ("aes-xts-plain64",
// "aes-cbc-essiv:sha256", ...), key and encryption sector size.
func NewSectorCipher(spec string, key []byte, sector int) (*Crypter, error) {
	parts := strings.SplitN(spec, "-", 3)
	if len(parts) != 3 || parts[0] != "aes" {
		return nil, fmt.Errorf("crypter: unsupported cipher %s", spec)
	}
	cr := &Crypter{sector: sector}
	var err error
	switch parts[1] {
	case "xts":
		if cr.xts, err = xts.NewCipher(aes.NewCipher, key); err != nil {
			return nil, err
		}
	case "cbc":
		if cr.cbc, err = aes.NewCipher(key); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("crypter: unsupported mode %s", parts[1])
	}
	switch parts[2] {
	case "plain64":
	case "plain":
		cr.iv.Plain32 = true
	case "essiv:sha256":
		h := sha256.Sum256(key)
		if cr.iv.ESSIV, err = aes.NewCipher(h[:]); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("crypter: unsupported IV %s", parts[2])
	}
	if cr.xts != nil && cr.iv.ESSIV != nil {
		return nil, fmt.Errorf("crypter: XTS with ESSIV isn't supported")
	}
	return cr, nil
}

// NewCrypter returns a crypter for the container's cipher and volume key.
func (c *Container) NewCrypter() (*Crypter, error) {
	return NewSectorCipher(c.Format.Cipher, c.VolumeKey, c.Sector)
}

func (cr *Crypter) ivNumber(ivSector uint64) uint64 {
	if cr.iv.Plain32 {
		return ivSector & 0xffffffff
	}
	return ivSector
}

// CryptSector de- or encrypts one encryption sector whose IV sector (in 512-byte units, any
// iv_tweak included) is ivSector.
func (cr *Crypter) CryptSector(dst, src []byte, ivSector uint64, encrypt bool) {
	n := cr.ivNumber(ivSector)
	switch {
	case cr.xts != nil && encrypt:
		cr.xts.Encrypt(dst, src, n)
	case cr.xts != nil:
		cr.xts.Decrypt(dst, src, n)
	default:
		var iv [16]byte
		binary.LittleEndian.PutUint64(iv[:], n)
		if cr.iv.ESSIV != nil {
			cr.iv.ESSIV.Encrypt(iv[:], iv[:])
		}
		if encrypt {
			cipher.NewCBCEncrypter(cr.cbc, iv[:]).CryptBlocks(dst, src)
		} else {
			cipher.NewCBCDecrypter(cr.cbc, iv[:]).CryptBlocks(dst, src)
		}
	}
}

// Crypt de- or encrypts data, which sits at byte off of the payload (both multiples of the
// encryption sector size).
func (cr *Crypter) Crypt(off int64, data []byte, encrypt bool) ([]byte, error) {
	return cr.CryptTweaked(off, 0, data, encrypt)
}

// CryptTweaked is Crypt with a LUKS2 iv_tweak (added to every IV sector).
func (cr *Crypter) CryptTweaked(off int64, ivTweak uint64, data []byte, encrypt bool) ([]byte, error) {
	if off%int64(cr.sector) != 0 || len(data)%cr.sector != 0 {
		return nil, fmt.Errorf("crypter: %d+%d isn't sector-aligned", off, len(data))
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += cr.sector {
		cr.CryptSector(out[i:i+cr.sector], data[i:i+cr.sector], uint64(off+int64(i))/512+ivTweak, encrypt)
	}
	return out, nil
}

// DecryptRegion reads and decrypts length bytes at payload offset off of the container as it
// sits in disk at base ("" and 0: its own image).
func (c *Container) DecryptRegion(off, length int64, disk string, base int64) ([]byte, error) {
	if disk == "" {
		disk = c.Path
	}
	f, err := os.Open(disk)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, length)
	if _, err := f.ReadAt(b, base+c.DataOffset+off); err != nil {
		return nil, err
	}
	cr, err := c.NewCrypter()
	if err != nil {
		return nil, err
	}
	return cr.Crypt(off, b, false)
}

// EncryptRegion encrypts plaintext into the payload at off (the inverse of DecryptRegion).
func (c *Container) EncryptRegion(off int64, plaintext []byte) error {
	cr, err := c.NewCrypter()
	if err != nil {
		return err
	}
	b, err := cr.Crypt(off, plaintext, true)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(c.Path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteAt(b, c.DataOffset+off)
	return err
}
