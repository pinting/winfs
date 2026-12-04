// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package image

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"

	"winvol.test/internal/hostexec"
)

// Part is a partition to put on a disk: the content of Source (its first Size bytes).
type Part struct {
	Source string
	Size   int64
	GPT    string // sgdisk type code (8300, 0700, ...)
	MBR    byte   // MBR partition type
}

// GPTDisk makes a GPT disk image (sgdisk, 512-byte sectors) with the partitions' content
// copied in; returns the partitions' byte offsets.
func GPTDisk(path string, parts []Part, size int64) ([]int64, error) {
	if err := Sparse(path, size); err != nil {
		return nil, err
	}
	args := []string{"sgdisk", "-o"}
	for i, p := range parts {
		n := i + 1
		args = append(args, fmt.Sprintf("-n%d:0:+%dK", n, p.Size/1024), fmt.Sprintf("-t%d:%s", n, p.GPT), fmt.Sprintf("-c%d:part%d", n, n))
	}
	if _, err := hostexec.Must(nil, append(args, path)...); err != nil {
		return nil, err
	}
	first := regexp.MustCompile(`First sector: (\d+)`)
	var offs []int64
	for i, p := range parts {
		r, err := hostexec.Must(nil, "sgdisk", "-i", strconv.Itoa(i+1), path)
		if err != nil {
			return nil, err
		}
		m := first.FindStringSubmatch(string(r.Stdout))
		if m == nil {
			return nil, fmt.Errorf("sgdisk -i %d: no first sector", i+1)
		}
		lba, _ := strconv.ParseInt(m[1], 10, 64)
		if err := CopyRegion(p.Source, 0, path, lba*512, p.Size, false); err != nil {
			return nil, err
		}
		offs = append(offs, lba*512)
	}
	return offs, nil
}

// MBRDisk makes an MBR disk image: partitions from 1 MiB on, each 1 MiB aligned, their
// LBAs in units of sector bytes; returns the partitions' byte offsets.
func MBRDisk(path string, parts []Part, size int64, sector int) ([]int64, error) {
	if err := Sparse(path, size); err != nil {
		return nil, err
	}
	mbr := make([]byte, 512)
	_, _ = rand.Read(mbr[440:444]) // disk signature
	var offs []int64
	pos := MiB
	for i, p := range parts {
		e := mbr[446+16*i:]
		copy(e[1:4], []byte{0xfe, 0xff, 0xff})
		e[4] = p.MBR
		copy(e[5:8], []byte{0xfe, 0xff, 0xff})
		binary.LittleEndian.PutUint32(e[8:], uint32(pos/int64(sector)))
		binary.LittleEndian.PutUint32(e[12:], uint32(p.Size/int64(sector)))
		if err := CopyRegion(p.Source, 0, path, pos, p.Size, false); err != nil {
			return nil, err
		}
		offs = append(offs, pos)
		pos += (p.Size + MiB - 1) / MiB * MiB
	}
	mbr[510], mbr[511] = 0x55, 0xaa
	return offs, WriteAt(path, 0, mbr)
}

// MBRPartition returns the byte offset and length of MBR partition n (1-based) of a disk image.
func MBRPartition(path string, n, sector int) (int64, int64, error) {
	b, err := ReadAt(path, 0, 512)
	if err != nil {
		return 0, 0, err
	}
	if b[510] != 0x55 || b[511] != 0xaa {
		return 0, 0, fmt.Errorf("%s: no MBR", path)
	}
	e := b[446+16*(n-1):]
	lba, cnt := int64(binary.LittleEndian.Uint32(e[8:])), int64(binary.LittleEndian.Uint32(e[12:]))
	if e[4] == 0 || cnt == 0 {
		return 0, 0, fmt.Errorf("%s: partition %d is empty", path, n)
	}
	return lba * int64(sector), cnt * int64(sector), nil
}

// MBRLogicalDisk makes an MBR disk image whose partitions are logical partitions in an
// extended partition (type 0x0F, the first primary entry), each preceded by its EBR one
// MiB before it; returns the partitions' byte offsets. Windows numbers them from 1.
func MBRLogicalDisk(path string, parts []Part, size int64, sector int) ([]int64, error) {
	if err := Sparse(path, size); err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	entry := func(b []byte, typ byte, lba, n int64) {
		copy(b[1:4], []byte{0xfe, 0xff, 0xff})
		b[4] = typ
		copy(b[5:8], []byte{0xfe, 0xff, 0xff})
		le.PutUint32(b[8:], uint32(lba))
		le.PutUint32(b[12:], uint32(n))
	}
	s := int64(sector)
	extStart := MiB
	pos := extStart
	var offs []int64
	type ebr struct{ at, part, next int64 }
	var ebrs []ebr
	for _, p := range parts {
		start := pos + MiB
		offs = append(offs, start)
		if err := CopyRegion(p.Source, 0, path, start, p.Size, false); err != nil {
			return nil, err
		}
		ebrs = append(ebrs, ebr{at: pos, part: start})
		pos = start + (p.Size+MiB-1)/MiB*MiB
	}
	for i, e := range ebrs {
		b := make([]byte, 512)
		entry(b[446:], parts[i].MBR, (e.part-e.at)/s, parts[i].Size/s)
		if i+1 < len(ebrs) {
			next := ebrs[i+1]
			end := next.part + (parts[i+1].Size+MiB-1)/MiB*MiB
			entry(b[462:], 0x05, (next.at-extStart)/s, (end-next.at)/s)
		}
		b[510], b[511] = 0x55, 0xaa
		if err := WriteAt(path, e.at, b); err != nil {
			return nil, err
		}
	}
	mbr := make([]byte, 512)
	_, _ = rand.Read(mbr[440:444])
	entry(mbr[446:], 0x0F, extStart/s, (pos-extStart)/s)
	mbr[510], mbr[511] = 0x55, 0xaa
	return offs, WriteAt(path, 0, mbr)
}
