// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package pattern holds the deterministic content shared with the guest tools
// (tests/guest/blktest.c and fsx.c): the generators must stay bit-for-bit identical, since
// the host recomputes what the guest wrote and compares it with what it finds on the disk.
package pattern

import "encoding/binary"

// Rng is xorshift64* (as in fsx.c).
type Rng struct{ x uint64 }

// NewRng seeds a generator for one stream.
func NewRng(seed, stream uint64) *Rng {
	x := seed*0x9E3779B97F4A7C15 + (stream+1)*0xD1B54A32D192ED03
	if x == 0 {
		x = 1
	}
	return &Rng{x}
}

// Next returns the next number.
func (r *Rng) Next() uint64 {
	x := r.x
	x ^= x >> 12
	x ^= x << 25
	x ^= x >> 27
	r.x = x
	return x * 0x2545F4914F6CDD1D
}

// Bytes is the content fsx writes for (seed, stream): little-endian words of the stream.
func Bytes(seed, stream uint64, length int) []byte {
	if length <= 0 {
		return []byte{}
	}
	r := NewRng(seed, stream)
	b := make([]byte, (length+7)/8*8)
	for i := 0; i < len(b); i += 8 {
		binary.LittleEndian.PutUint64(b[i:], r.Next())
	}
	return b[:length]
}

// U64 is the first number of a stream.
func U64(seed, stream uint64) uint64 { return NewRng(seed, stream).Next() }

// UnitSize is the granule of blktest's content: every 512-byte unit is a function of the
// seed, its number and its generation.
const UnitSize = 512

// Trimmed marks a unit whose content is undefined (TRIMmed) in a generation map.
const Trimmed = 0xFFFFFFFF

// Unit writes the content of unit u at generation g into dst (512 bytes): word w is
// splitmix64(seed*K1 + u*K2 + g*K3 + w), as blktest.c writes it.
func Unit(dst []byte, seed, u, g uint64) {
	base := seed*0x9E3779B97F4A7C15 + u*0xD1B54A32D192ED03 + g*0x94D049BB133111EB
	for w := uint64(0); w < 64; w++ {
		x := base + w
		x ^= x >> 30
		x *= 0xBF58476D1CE4E5B9
		x ^= x >> 27
		x *= 0x94D049BB133111EB
		x ^= x >> 31
		binary.LittleEndian.PutUint64(dst[8*w:], x)
	}
}

// Block is the content of len(gens) consecutive units starting at firstUnit, unit i at
// generation gens[i].
func Block(seed, firstUnit uint64, gens []uint64) []byte {
	b := make([]byte, len(gens)*UnitSize)
	for i, g := range gens {
		Unit(b[i*UnitSize:], seed, firstUnit+uint64(i), g)
	}
	return b
}

// Uniform is the content of n units starting at firstUnit, all at generation g.
func Uniform(seed, firstUnit uint64, n int, g uint64) []byte {
	b := make([]byte, n*UnitSize)
	for i := 0; i < n; i++ {
		Unit(b[i*UnitSize:], seed, firstUnit+uint64(i), g)
	}
	return b
}
