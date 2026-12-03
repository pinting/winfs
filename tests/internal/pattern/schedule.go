// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package pattern

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Extent is a run of sectors.
type Extent struct{ Start, Count uint64 }

// Schedule recomputes what "blktest run" writes and trims in each epoch (plan_epoch in
// blktest.c): it depends only on the seed and the device geometry.
type Schedule struct {
	Seed       uint64
	Sector     uint64 // the volume's sector size
	IOs        int
	Trims      int
	MaxSectors uint64
	nsectors   uint64
	su         uint64 // units per sector
	NUnits     uint64
}

// NewSchedule describes a run over a volume of size bytes.
func NewSchedule(seed uint64, size int64, sector int, ios, maxSectors, trims int) *Schedule {
	s := &Schedule{Seed: seed, Sector: uint64(sector), IOs: ios, Trims: trims}
	s.nsectors = uint64(size) / s.Sector
	s.su = s.Sector / UnitSize
	s.NUnits = uint64(size) / UnitSize
	s.MaxSectors = min(uint64(maxSectors), s.nsectors)
	return s
}

// Epoch returns the writes and trims of epoch e (1-based).
func (s *Schedule) Epoch(e int) (writes, trims []Extent) {
	r := NewRng(s.Seed, uint64(1000+e))
	busy := make([]bool, s.nsectors)
	pick := func(maxCount uint64) (Extent, bool) {
		count := min(1+r.Next()%maxCount, s.nsectors)
		start := r.Next() % (s.nsectors - count + 1)
		for i := start; i < start+count; i++ {
			if busy[i] {
				return Extent{}, false
			}
		}
		for i := start; i < start+count; i++ {
			busy[i] = true
		}
		return Extent{start, count}, true
	}
	for i := 0; i < s.IOs; i++ {
		if x, ok := pick(s.MaxSectors); ok {
			writes = append(writes, x)
		}
	}
	for i := 0; i < s.Trims; i++ {
		if x, ok := pick(s.MaxSectors * 4); ok {
			trims = append(trims, x)
		}
	}
	return writes, trims
}

func (s *Schedule) mark(gens []uint64, x Extent, g uint64) {
	for u := x.Start * s.su; u < (x.Start+x.Count)*s.su; u++ {
		gens[u] = g
	}
}

// Replay returns the generation of every unit after the given number of completed epochs.
func (s *Schedule) Replay(epochs int) []uint64 {
	gens := make([]uint64, s.NUnits)
	for e := 1; e <= epochs; e++ {
		w, t := s.Epoch(e)
		for _, x := range w {
			s.mark(gens, x, uint64(e))
		}
		for _, x := range t {
			s.mark(gens, x, Trimmed)
		}
	}
	return gens
}

// CheckAfterCrash checks a decrypted payload (at offset in image) after a power cut during
// epoch acked+1: every unit must hold its generation as of epoch acked, or acked+1 if that
// epoch wrote it; trimmed units may hold anything. Returns the problems (at most ~30).
func (s *Schedule) CheckAfterCrash(image string, acked int, offset int64) ([]string, error) {
	gens := s.Replay(acked)
	writes, trims := s.Epoch(acked + 1)
	const none = ^uint64(0)
	alt := make([]uint64, s.NUnits)
	for i := range alt {
		alt[i] = none
	}
	for _, x := range writes {
		s.mark(alt, x, uint64(acked+1))
	}
	for _, x := range trims {
		s.mark(gens, x, Trimmed)
	}
	f, err := os.Open(image)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(io.NewSectionReader(f, offset, int64(s.NUnits)*UnitSize), 4<<20)
	var problems []string
	got := make([]byte, UnitSize)
	want := make([]byte, UnitSize)
	for u := uint64(0); u < s.NUnits; u++ {
		if _, err := io.ReadFull(r, got); err != nil {
			return nil, fmt.Errorf("%s: short read at unit %d: %w", image, u, err)
		}
		g := gens[u]
		if g == Trimmed {
			continue
		}
		Unit(want, s.Seed, u, g)
		if bytes.Equal(got, want) {
			continue
		}
		if a := alt[u]; a != none {
			Unit(want, s.Seed, u, a)
			if bytes.Equal(got, want) {
				continue
			}
		}
		if len(problems) >= 30 {
			return append(problems, "..."), nil
		}
		problems = append(problems, fmt.Sprintf("unit %d: neither generation %d nor an in-flight write", u, g))
	}
	return problems, nil
}

// ParseGenMap reads blktest's final state: lines "start count gen" (run-length encoded).
func ParseGenMap(text string) ([]uint64, error) {
	var gens []uint64
	for _, line := range strings.Split(text, "\n") {
		p := strings.Fields(line)
		if len(p) != 3 {
			continue
		}
		start, err1 := strconv.ParseUint(p[0], 10, 64)
		count, err2 := strconv.ParseUint(p[1], 10, 64)
		g, err3 := strconv.ParseUint(p[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if start != uint64(len(gens)) {
			return nil, fmt.Errorf("gap in the generation map at unit %d", len(gens))
		}
		for i := uint64(0); i < count; i++ {
			gens = append(gens, g)
		}
	}
	return gens, nil
}

// WriteImage fills a plaintext payload of size bytes with generation-0 units.
func WriteImage(path string, size int64, seed uint64) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 4<<20)
	unit := make([]byte, UnitSize)
	for u := uint64(0); u < uint64(size)/UnitSize; u++ {
		Unit(unit, seed, u, 0)
		if _, err := w.Write(unit); err != nil {
			f.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
