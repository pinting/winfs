// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package image handles disk images on the host: sparse files, byte regions, hashes and
// partition tables.
package image

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// Size units.
const (
	KiB int64 = 1 << 10
	MiB int64 = 1 << 20
	GiB int64 = 1 << 30
	TiB int64 = 1 << 40
)

// Sparse creates (or replaces) a sparse file of size bytes.
func Sparse(path string, size int64) error {
	_ = os.Remove(path)
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// CopyRegion copies length bytes from src at srcOff to dst at dstOff; create makes dst a
// new sparse file of dstOff+length bytes first.
func CopyRegion(src string, srcOff int64, dst string, dstOff, length int64, create bool) error {
	if create {
		if err := Sparse(dst, dstOff+length); err != nil {
			return err
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer out.Close()
	buf := make([]byte, 8*MiB)
	for left := length; left > 0; {
		n := min(int64(len(buf)), left)
		k, err := in.ReadAt(buf[:n], srcOff)
		if int64(k) < n {
			return fmt.Errorf("%s is shorter than expected (at %d): %v", src, srcOff+int64(k), err)
		}
		if allZero(buf[:n]) {
			// keep holes in sparse images (the target region is zero only if the file was
			// created here or already is a hole: write anyway unless create)
			if !create {
				if _, err := out.WriteAt(buf[:n], dstOff); err != nil {
					return err
				}
			}
		} else if _, err := out.WriteAt(buf[:n], dstOff); err != nil {
			return err
		}
		srcOff += n
		dstOff += n
		left -= n
	}
	return nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// ReadAt reads length bytes at off.
func ReadAt(path string, off, length int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, length)
	if _, err := f.ReadAt(b, off); err != nil {
		return nil, fmt.Errorf("%s: reading %d bytes at %d: %w", path, length, off, err)
	}
	return b, nil
}

// WriteAt writes data at off of an existing file.
func WriteAt(path string, off int64, data []byte) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteAt(data, off)
	return err
}

// RegionSHA256 hashes length bytes at off (fewer if the file ends first).
func RegionSHA256(path string, off, length int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, off, length)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FileSHA256 hashes a whole file.
func FileSHA256(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	return RegionSHA256(path, 0, st.Size())
}

// BytesSHA256 hashes data (hex).
func BytesSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ZeroBlocks counts the all-zero 4 KiB blocks from off to the end (discarded ranges of a
// disk image read back as zeroes).
func ZeroBlocks(path string, off int64) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	buf := make([]byte, 4*MiB)
	z := 0
	for {
		n, err := f.ReadAt(buf, off)
		for i := 0; i+4096 <= n; i += 4096 {
			if allZero(buf[i : i+4096]) {
				z++
			}
		}
		off += int64(n)
		if err == io.EOF || n == 0 {
			return z, nil
		}
		if err != nil {
			return z, err
		}
	}
}
