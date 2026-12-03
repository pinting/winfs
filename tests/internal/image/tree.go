// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package image

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"winvol.test/internal/pattern"
)

// Tree is a set of files: relative slash-separated path -> sha256 (hex).
type Tree map[string]string

// Prefixed returns the tree with every path under dir/.
func (t Tree) Prefixed(dir string) Tree {
	out := Tree{}
	for k, v := range t {
		out[dir+"/"+k] = v
	}
	return out
}

// Merge returns the union of the trees (later ones win).
func Merge(trees ...Tree) Tree {
	out := Tree{}
	for _, t := range trees {
		for k, v := range t {
			out[k] = v
		}
	}
	return out
}

// Files is a set of files with their content, keyed by name.
type Files map[string][]byte

// Tree returns the hashes of the files.
func (f Files) Tree() Tree {
	t := Tree{}
	for k, v := range f {
		t[k] = BytesSHA256(v)
	}
	return t
}

// MakeTree writes a deterministic file tree under root (replacing it): sizes around sector
// and page boundaries, unicode and long names, and four directories of small files.
func MakeTree(root string, seed uint64) (Tree, error) {
	if err := os.RemoveAll(root); err != nil {
		return nil, err
	}
	type entry struct {
		name string
		size int
	}
	var names []entry
	for _, s := range []int{0, 1, 511, 512, 513, 4095, 4096, 4097, 65535, 65536, 65537, 1048575, 1048576 + 3,
		7*int(MiB) + 17, 33*int(MiB) + 5} {
		names = append(names, entry{fmt.Sprintf("size_%d.bin", s), s})
	}
	names = append(names, entry{"unicode_árvíztűrő_日本語_данные.txt", 12345})
	names = append(names, entry{"long_" + strings.Repeat("x", 200) + ".dat", 777})
	for d := 0; d < 4; d++ {
		for f := 0; f < 60; f++ {
			names = append(names, entry{fmt.Sprintf("dir%d/sub%d/small_%03d.bin", d, f%3, f),
				int(pattern.U64(seed, uint64(50000+d*100+f)) % 20000)})
		}
	}
	out := Tree{}
	for i, e := range names {
		p := filepath.Join(root, filepath.FromSlash(e.name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		data := pattern.Bytes(seed, uint64(10000+i), e.size)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			return nil, err
		}
		out[e.name] = BytesSHA256(data)
	}
	return out, nil
}

// HashTree hashes every file under root.
func HashTree(root string) (Tree, error) {
	out := Tree{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		h, err := FileSHA256(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = h
		return nil
	})
	return out, err
}

// Compare lists how got differs from expected; paths in got starting with one of ignore
// are allowed extras.
func Compare(expected, got Tree, ignore ...string) []string {
	var problems []string
	for k, h := range expected {
		g, ok := got[k]
		switch {
		case !ok:
			problems = append(problems, "missing: "+k)
		case g != h:
			problems = append(problems, "content differs: "+k)
		}
	}
	for k := range got {
		if _, ok := expected[k]; ok {
			continue
		}
		ignored := false
		for _, i := range ignore {
			if strings.HasPrefix(k, i) {
				ignored = true
				break
			}
		}
		if !ignored {
			problems = append(problems, "unexpected: "+k)
		}
	}
	sort.Strings(problems)
	return problems
}
