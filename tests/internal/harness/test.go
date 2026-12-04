// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package harness runs the integration tests: it expands the registered tests over the
// selected file systems and stacks, gives each run a context (the VM, the guest, host
// images and their cleanup), and records the results.
//
// Every test targets one layer of the storage stack:
//
//	luks  the decrypted block device itself (raw volumes, no file system): data placement
//	      and encryption, key handling, flushes, power cuts, removal, sizes, speed.
//	fs    a file system on top of the volume: its integrity and behaviour through the
//	      layer below, and the volume's lifecycle with a mounted file system (close,
//	      removal, sleep, reboot). File system tests run once per selected file system and
//	      stack: on WinLUKS ("luks"), and, where meaningful, on a plain disk without
//	      encryption ("plain"), the baseline the differential tests compare against.
package harness

import (
	"fmt"
	"sort"
	"strings"

	"winvol.test/internal/fs"
)

// Layer is the part of the storage stack a test exercises.
type Layer string

const (
	LayerLUKS Layer = "luks"
	LayerFS   Layer = "fs"
)

// Stack is what lies under the file system in a file system test.
type Stack string

const (
	StackLUKS  Stack = "luks"  // the file system on a WinLUKS volume
	StackPlain Stack = "plain" // the file system on a plain disk partition, no encryption
)

// Encrypted reports whether the stack has WinLUKS in it.
func (s Stack) Encrypted() bool { return s == StackLUKS }

// Test is a registered test.
type Test struct {
	ID    string // L3, F2: layer letter and number
	Name  string // short slug: raw-oracle
	Layer Layer
	Title string
	Run   func(c *Ctx)

	// Plain: a file system test that is meaningful without WinLUKS too (runs on the plain
	// stack when it is selected). Tests of WinLUKS' own behaviour (close, removal, sleep)
	// aren't.
	Plain bool
	// Needs: the file system capabilities the test needs (nil: any file system); NeedsWhat
	// names them (for the skip message).
	Needs     func(fs.Caps) bool
	NeedsWhat string
	// NoPlainWhy: why a test without a plain variant has none (default: it tests WinLUKS itself).
	NoPlainWhy string
	// Reboots: the test restarts the guest or cuts its power. Such tests don't run under
	// Driver Verifier (its settings would have to survive them).
	Reboots bool
	// LowResources: runs only in the low-resources simulation pass of a verifier run.
	LowResources bool
	// FSOnly: the test is about one file system (its Name()) and makes its own plain
	// disks; it runs once, with that file system on the plain stack, when both are selected
	FSOnly string
}

var registry []*Test

// Register adds a test (from the suites' init functions).
func Register(t Test) {
	for _, o := range registry {
		// names may repeat across layers (--only flush selects both layers' flush tests)
		if o.ID == t.ID || o.Name == t.Name && o.Layer == t.Layer {
			panic("duplicate test " + t.ID + " " + t.Name)
		}
	}
	registry = append(registry, &t)
}

// Tests returns the registered tests, LUKS layer first, in ID order.
func Tests() []*Test {
	out := append([]*Test(nil), registry...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Layer != out[j].Layer {
			return out[i].Layer == LayerLUKS
		}
		return idNum(out[i].ID) < idNum(out[j].ID)
	})
	return out
}

func idNum(id string) int {
	n := 0
	fmt.Sscanf(strings.TrimLeft(id, "LF"), "%d", &n)
	return n
}

// Instance is one run of a test: a file system test on one file system and stack.
type Instance struct {
	Test  *Test
	FS    fs.FileSystem // nil for LUKS layer tests
	Stack Stack
}

// Name identifies the instance: L3, or F2[ntfs@luks].
func (i Instance) Name() string {
	if i.FS == nil {
		return i.Test.ID
	}
	return fmt.Sprintf("%s[%s@%s]", i.Test.ID, i.FS.Name(), i.Stack)
}

// Selection is what to run.
type Selection struct {
	Layers []Layer
	FS     []fs.FileSystem
	Stacks []Stack
	Only   []string // test IDs, names or instance names; empty: all
	Skip   []string
}

func matches(i Instance, pats []string) bool {
	for _, p := range pats {
		if strings.EqualFold(p, i.Test.ID) || strings.EqualFold(p, i.Test.Name) || strings.EqualFold(p, i.Name()) {
			return true
		}
	}
	return false
}

// Skipped is an instance left out, and why.
type Skipped struct {
	Instance Instance
	Why      string
}

// Expand lists the instances a selection runs (and the ones it leaves out for a reason).
func (s Selection) Expand(lowResources bool) ([]Instance, []Skipped) {
	var run []Instance
	var skipped []Skipped
	hasLayer := func(l Layer) bool {
		for _, x := range s.Layers {
			if x == l {
				return true
			}
		}
		return false
	}
	for _, t := range Tests() {
		if !hasLayer(t.Layer) || t.LowResources != lowResources {
			continue
		}
		var cands []Instance
		if t.Layer == LayerLUKS {
			cands = []Instance{{Test: t, Stack: StackLUKS}}
		} else {
			for _, f := range s.FS {
				for _, st := range s.Stacks {
					cands = append(cands, Instance{Test: t, FS: f, Stack: st})
				}
			}
		}
		for _, i := range cands {
			if len(s.Only) > 0 && !matches(i, s.Only) || matches(i, s.Skip) {
				continue
			}
			if t.FSOnly != "" && (i.FS == nil || i.FS.Name() != t.FSOnly || i.Stack != StackPlain) {
				continue
			}
			switch {
			case i.FS != nil && i.Stack == StackPlain && !t.Plain:
				why := t.NoPlainWhy
				if why == "" {
					why = "tests WinLUKS itself"
				}
				skipped = append(skipped, Skipped{i, "no plain-disk variant: " + why})
			case i.FS != nil && t.Needs != nil && !t.Needs(i.FS.Caps()):
				skipped = append(skipped, Skipped{i, i.FS.Windows() + " has no " + t.NeedsWhat})
			default:
				run = append(run, i)
			}
		}
	}
	return run, skipped
}
