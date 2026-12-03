// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package image

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The tree must be the one the earlier Python suite made (same names, sizes and content).
func TestMakeTree(t *testing.T) {
	tree, err := MakeTree(filepath.Join(t.TempDir(), "tree"), 99)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range tree {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "\t" + tree[k] + "\n")
	}
	h := sha256.Sum256([]byte(b.String()))
	if got := hex.EncodeToString(h[:]); len(tree) != 257 || got != "05924eb9bfc6bf55adaf80ddf2664225d450b2dcc0094240becdb82e91c3136f" {
		t.Errorf("tree: %d files, hash %s", len(tree), got)
	}
	back, err := HashTree(filepath.Join(filepath.Dir(filepath.Join(t.TempDir(), "x")), "tree"))
	if err == nil && len(back) != 0 {
		t.Errorf("HashTree of a missing directory: %v", back)
	}
}
