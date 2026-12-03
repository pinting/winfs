// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package pattern

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// The expected values come from the suite's earlier Python implementation, which was
// checked against the guest tools (blktest.c, fsx.c) in VM runs: the host's model must
// produce exactly what the tools write.

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestBytes(t *testing.T) {
	if got := sum(Bytes(20261202, 77, 100003)); got != "66c89d6528f79f5ac927fd567c3ce8410515deae84533ce1194306207999b71a" {
		t.Errorf("Bytes: %s", got)
	}
	if got := U64(5, 9); got != 16628301680004908858 {
		t.Errorf("U64: %d", got)
	}
}

func TestBlock(t *testing.T) {
	var gens []uint64
	for i := 0; i < 3; i++ {
		gens = append(gens, 0, 1, 2, 3, Trimmed, 7)
	}
	if got := sum(Block(42, 1000, gens)); got != "4ef71e4fc28412211a5b1bb4314adbebfbc9e5b3546ea29e130a25f483c16d18" {
		t.Errorf("Block: %s", got)
	}
}

func TestSchedule(t *testing.T) {
	s := NewSchedule(1234, 64<<20, 4096, 200, 128, 10)
	g := s.Replay(7)
	var parts []string
	for _, x := range g {
		parts = append(parts, fmt.Sprint(x))
	}
	if got := sum([]byte(strings.Join(parts, ","))); got != "f9e0a1d177854b07c6ba99a537c5f1c199b7648c4a58cb484a1b23094eeff1ad" {
		t.Errorf("Replay: %s", got)
	}
	w, tr := s.Epoch(3)
	want := []Extent{{5006, 48}, {4424, 6}, {3037, 40}, {15906, 46}, {15025, 21}}
	for i, x := range want {
		if w[i] != x {
			t.Errorf("Epoch 3 write %d: %v, want %v", i, w[i], x)
		}
	}
	if len(w) != 114 || len(tr) != 1 || tr[0] != (Extent{5739, 7}) {
		t.Errorf("Epoch 3: %d writes, trims %v", len(w), tr)
	}
}

func TestJournal(t *testing.T) {
	want := []int{28915, 135447, 73020, 175433, 39138, 176939, 1571737, 62395, 152351, 169106, 104650, 38443, 193947, 3070454,
		72418, 12384, 91552, 105738, 144665}
	for k := 1; k < 20; k++ {
		if got := journalSize(7, k); got != want[k-1] {
			t.Errorf("journalSize(7, %d) = %d, want %d", k, got, want[k-1])
		}
	}
	if ops := journalSchedule(4); len(ops) != 2 || ops[1].op != 'R' {
		t.Errorf("journalSchedule(4) = %v", ops)
	}
}
