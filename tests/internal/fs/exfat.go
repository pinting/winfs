// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"

	"winvol.test/internal/hostexec"
	"winvol.test/internal/image"
)

// ExFAT: made by exfatprogs' mkfs.exfat, checked by fsck.exfat, read by a small reader
// written here from the specification (independent of both Windows and exfatprogs).
type ExFAT struct{}

func init() { register(ExFAT{}) }

func (ExFAT) Name() string    { return "exfat" }
func (ExFAT) Windows() string { return "exFAT" }
func (ExFAT) Caps() Caps      { return Caps{} }

func (ExFAT) Mkfs(img string, size int64, label string, sector int, files image.Files) error {
	if len(files) > 0 {
		return ErrNoHostFiles
	}
	if err := image.Sparse(img, size); err != nil {
		return err
	}
	_, err := hostexec.Must(nil, "mkfs.exfat", "-s", strconv.Itoa(sector), "-L", label, img)
	return err
}

func (ExFAT) Check(img string) (bool, string, error) {
	r, err := hostexec.Run(nil, 0, "fsck.exfat", "-n", "-v", img)
	if err != nil {
		return false, "", err
	}
	return r.Code == 0, r.Output(), nil
}

func (ExFAT) Read(img, work string) (image.Tree, error) {
	r, err := openExfat(img)
	if err != nil {
		return nil, err
	}
	defer r.f.Close()
	t := image.Tree{}
	err = r.walk(0, 0, false, "", func(path string, first uint32, vlen, dlen uint64, nofat bool) error {
		// folders Windows manages itself (the shell makes a Recycle Bin on drives it mounts),
		// as the NTFS reader skips them
		if strings.HasPrefix(path, "System Volume Information") || strings.HasPrefix(path, "$RECYCLE.BIN") {
			return nil
		}
		data, err := r.chain(first, dlen, nofat)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		h := sha256.Sum256(data[:vlen])
		t[path] = hex.EncodeToString(h[:])
		return nil
	})
	return t, err
}

func (ExFAT) VerifyLayout(read func(off, n int64) ([]byte, error), size int64, sector int) error {
	for _, s := range []int64{0, 12} { // main and backup boot regions
		b, err := read(s*int64(sector), int64(sector))
		if err != nil {
			return err
		}
		if string(b[3:11]) != "EXFAT   " {
			return fmt.Errorf("no exFAT boot sector at sector %d", s)
		}
		bps := int64(1) << b[108]
		if vl := int64(binary.LittleEndian.Uint64(b[72:])) * bps; vl > size || vl < size-size/16 {
			return fmt.Errorf("boot sector %d: volume length %d for a %d-byte volume", s, vl, size)
		}
	}
	return nil
}

func (ExFAT) ChkdskTolerates(string) (bool, string) { return false, "" }

// exfatReader is a minimal read-only exFAT reader.
type exfatReader struct {
	f               *os.File
	fatOff, heapOff int64
	clusters, root  uint32
	bps, csize      int64
}

func openExfat(path string) (*exfatReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	bs := make([]byte, 512)
	if _, err := f.ReadAt(bs, 0); err != nil || string(bs[3:11]) != "EXFAT   " {
		f.Close()
		return nil, fmt.Errorf("%s: not exFAT", path)
	}
	le := binary.LittleEndian
	r := &exfatReader{f: f, bps: 1 << bs[108]}
	r.fatOff = int64(le.Uint32(bs[80:])) * r.bps
	r.heapOff = int64(le.Uint32(bs[88:])) * r.bps
	r.clusters = le.Uint32(bs[92:])
	r.root = le.Uint32(bs[96:])
	r.csize = r.bps << bs[109]
	return r, nil
}

func (r *exfatReader) fat(c uint32) (uint32, error) {
	b := make([]byte, 4)
	_, err := r.f.ReadAt(b, r.fatOff+int64(c)*4)
	return binary.LittleEndian.Uint32(b), err
}

func (r *exfatReader) cluster(c uint32) ([]byte, error) {
	if c < 2 || c >= r.clusters+2 {
		return nil, fmt.Errorf("bad cluster %d", c)
	}
	b := make([]byte, r.csize)
	_, err := r.f.ReadAt(b, r.heapOff+int64(c-2)*r.csize)
	return b, err
}

// chain reads length bytes of a cluster chain (contiguous if nofat).
func (r *exfatReader) chain(first uint32, length uint64, nofat bool) ([]byte, error) {
	if first == 0 || length == 0 {
		return []byte{}, nil
	}
	out := make([]byte, 0, length)
	c := first
	for n := (int64(length) + r.csize - 1) / r.csize; n > 0; n-- {
		b, err := r.cluster(c)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
		if nofat {
			c++
		} else if c, err = r.fat(c); err != nil {
			return nil, err
		}
	}
	return out[:length], nil
}

type exfatVisit func(path string, first uint32, vlen, dlen uint64, nofat bool) error

func (r *exfatReader) walk(first uint32, length uint64, nofat bool, prefix string, visit exfatVisit) error {
	var data []byte
	if first == 0 { // the root directory: follow the FAT to its end
		for c := r.root; c >= 2 && c < r.clusters+2; {
			b, err := r.cluster(c)
			if err != nil {
				return err
			}
			data = append(data, b...)
			if c, err = r.fat(c); err != nil {
				return err
			}
		}
	} else {
		var err error
		if data, err = r.chain(first, length, nofat); err != nil {
			return err
		}
	}
	le := binary.LittleEndian
	for i := 0; i+32 <= len(data); {
		t := data[i]
		if t == 0 {
			return nil
		}
		if t != 0x85 {
			i += 32
			continue
		}
		sec := int(data[i+1])
		attrs := le.Uint16(data[i+4:])
		if i+32*(sec+1) > len(data) {
			return fmt.Errorf("truncated directory entry set")
		}
		se := data[i+32 : i+64]
		if se[0] != 0xC0 {
			return fmt.Errorf("missing stream extension")
		}
		nf := se[1]&2 != 0
		namelen := int(se[3])
		vlen := le.Uint64(se[8:])
		cl := le.Uint32(se[20:])
		dlen := le.Uint64(se[24:])
		var units []uint16
		for k := 2; k <= sec; k++ {
			ne := data[i+32*k : i+32*k+32]
			if ne[0] != 0xC1 {
				return fmt.Errorf("missing file name entry")
			}
			for j := 2; j < 32; j += 2 {
				units = append(units, le.Uint16(ne[j:]))
			}
		}
		name := string(utf16.Decode(units[:min(namelen, len(units))]))
		var err error
		if attrs&0x10 != 0 {
			err = r.walk(cl, dlen, nf, prefix+name+"/", visit)
		} else {
			err = visit(prefix+name, cl, vlen, dlen, nf)
		}
		if err != nil {
			return err
		}
		i += 32 * (sec + 1)
	}
	return nil
}
