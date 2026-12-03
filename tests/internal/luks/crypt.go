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
)

// Crypter de- and encrypts payload regions with Go's AES, for containers too big for
// cryptsetup's whole-payload decryption. The IV rules are dm-crypt's: the IV sector counts
// 512-byte units from the start of the payload (also with bigger encryption sectors);
// plain64 is that number, little-endian, in 16 bytes; plain truncates it to 32 bits;
// essiv:sha256 encrypts it with AES under SHA-256(volume key). Tests check it against
// cryptsetup (CheckOracle) before trusting it.
type Crypter struct {
	mode   string // xts or cbc
	iv     string // plain64, plain, essiv:sha256
	sector int
	k1, k2 cipher.Block // XTS: data and tweak keys; CBC: k1
	essiv  cipher.Block
}

// NewCrypter returns a crypter for the container's cipher and volume key.
func (c *Container) NewCrypter() (*Crypter, error) {
	parts := strings.SplitN(c.Format.Cipher, "-", 3)
	if len(parts) != 3 || parts[0] != "aes" {
		return nil, fmt.Errorf("crypter: unsupported cipher %s", c.Format.Cipher)
	}
	cr := &Crypter{mode: parts[1], iv: parts[2], sector: c.Sector}
	vk := c.VolumeKey
	var err error
	switch cr.mode {
	case "xts":
		if cr.k1, err = aes.NewCipher(vk[:len(vk)/2]); err != nil {
			return nil, err
		}
		if cr.k2, err = aes.NewCipher(vk[len(vk)/2:]); err != nil {
			return nil, err
		}
	case "cbc":
		if cr.k1, err = aes.NewCipher(vk); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("crypter: unsupported mode %s", cr.mode)
	}
	if strings.HasPrefix(cr.iv, "essiv") {
		h := sha256.Sum256(vk)
		if cr.essiv, err = aes.NewCipher(h[:]); err != nil {
			return nil, err
		}
	}
	return cr, nil
}

func (cr *Crypter) ivFor(off int64) [16]byte {
	n := uint64(off / 512)
	if cr.iv == "plain" {
		n &= 0xffffffff
	}
	var iv [16]byte
	binary.LittleEndian.PutUint64(iv[:], n)
	if cr.essiv != nil {
		cr.essiv.Encrypt(iv[:], iv[:])
	}
	return iv
}

// mul2 multiplies an XTS tweak by x in GF(2^128) (little-endian convention, IEEE P1619).
func mul2(t *[16]byte) {
	carry := t[15] >> 7
	for i := 15; i > 0; i-- {
		t[i] = t[i]<<1 | t[i-1]>>7
	}
	t[0] = t[0]<<1 ^ carry*0x87
}

func (cr *Crypter) xts(dst, src []byte, iv [16]byte, encrypt bool) {
	var t [16]byte
	cr.k2.Encrypt(t[:], iv[:])
	var x [16]byte
	for i := 0; i < len(src); i += 16 {
		for j := 0; j < 16; j++ {
			x[j] = src[i+j] ^ t[j]
		}
		if encrypt {
			cr.k1.Encrypt(x[:], x[:])
		} else {
			cr.k1.Decrypt(x[:], x[:])
		}
		for j := 0; j < 16; j++ {
			dst[i+j] = x[j] ^ t[j]
		}
		mul2(&t)
	}
}

// Crypt de- or encrypts data, which sits at byte off of the payload (both multiples of the
// encryption sector size).
func (cr *Crypter) Crypt(off int64, data []byte, encrypt bool) ([]byte, error) {
	if off%int64(cr.sector) != 0 || len(data)%cr.sector != 0 {
		return nil, fmt.Errorf("crypter: %d+%d isn't sector-aligned", off, len(data))
	}
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += cr.sector {
		iv := cr.ivFor(off + int64(i))
		blk, o := data[i:i+cr.sector], out[i:i+cr.sector]
		switch {
		case cr.mode == "xts":
			cr.xts(o, blk, iv, encrypt)
		case encrypt:
			cipher.NewCBCEncrypter(cr.k1, iv[:]).CryptBlocks(o, blk)
		default:
			cipher.NewCBCDecrypter(cr.k1, iv[:]).CryptBlocks(o, blk)
		}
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
