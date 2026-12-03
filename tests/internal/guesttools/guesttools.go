// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package guesttools builds command lines for the suite's own guest tools
// (tests/guest: blktest.exe, fsx.exe, ejector.exe) and reads their output.
package guesttools

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// VolumeDevice is the device path of WinLUKS volume n (for raw I/O).
func VolumeDevice(n int) string { return fmt.Sprintf(`\\?\GLOBALROOT\Device\WinLuksVolume%d`, n) }

// BlkRun is a "blktest run": epochs of random non-overlapping writes (generation e in epoch
// e), concurrent read checks, optional TRIMs, a flush per epoch and an acknowledgement log.
type BlkRun struct {
	Device     string
	Seed       uint64
	Epochs     int
	IOs        int
	Threads    int
	MaxSectors int
	Trims      int
	AckLog     string // "" = none
	MapOut     string // final generation map, "" = none
	// Flags: --verify-start, --verify-end, --fresh, --no-flush
	Flags []string
}

// DefaultVerify checks the device against generation 0 first and the model at the end.
var DefaultVerify = []string{"--verify-start", "--verify-end"}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Args are the tool's arguments (after the executable).
func (b BlkRun) Args() string {
	return fmt.Sprintf("run %s %d %d %d %d %d %d %s %s %s", b.Device, b.Seed, b.Epochs, b.IOs, b.Threads, b.MaxSectors, b.Trims,
		dash(b.AckLog), dash(b.MapOut), strings.Join(b.Flags, " "))
}

// PSArgs quotes the device for PowerShell's call operator.
func (b BlkRun) PSArgs() string {
	return strings.Replace(b.Args(), b.Device, "'"+b.Device+"'", 1)
}

// OK reports whether a blktest run finished cleanly (with the verifications it asked for).
func (b BlkRun) OK(out string) bool {
	if !strings.Contains(out, "BLKTEST_OK") {
		return false
	}
	for _, f := range b.Flags {
		switch f {
		case "--verify-start":
			if !strings.Contains(out, "VERIFY start: ok") {
				return false
			}
		case "--verify-end":
			if !strings.Contains(out, "VERIFY end: ok") {
				return false
			}
		}
	}
	return true
}

// Region is "blktest region": write or check one byte range at a generation.
func Region(dev string, seed uint64, gen int, verb string, off, length int64) string {
	return fmt.Sprintf("region '%s' %d %d %s %d %d", dev, seed, gen, verb, off, length)
}

// Edge is "blktest edge": bounds, alignment, odd buffers, big transfers.
func Edge(dev string) string { return fmt.Sprintf("edge '%s'", dev) }

// Bench is "blktest bench".
func Bench(dev string, mib, blockKiB, depth int, random bool) string {
	s := fmt.Sprintf("bench '%s' %d %d %d", dev, mib, blockKiB, depth)
	if random {
		s += " random"
	}
	return s
}

var benchRE = regexp.MustCompile(`write (\d+) MB/s, read (\d+) MB/s`)

// BenchResult parses a bench's write and read speed (MB/s).
func BenchResult(out string) (w, r int, ok bool) {
	m := benchRE.FindStringSubmatch(out)
	if m == nil {
		return 0, 0, false
	}
	w, _ = strconv.Atoi(m[1])
	r, _ = strconv.Atoi(m[2])
	return w, r, true
}

// LastAck returns the last epoch an acknowledgement log ("E <n>" lines) acknowledged.
func LastAck(text string) int {
	last := 0
	for _, l := range strings.Split(text, "\n") {
		p := strings.Fields(l)
		if len(p) == 2 && p[0] == "E" {
			if n, err := strconv.Atoi(p[1]); err == nil {
				last = n
			}
		}
	}
	return last
}

var handlesRE = regexp.MustCompile(`HANDLES (\d+)`)

// Handles parses "fsx handles" (-1 if it printed no count).
func Handles(out string) int {
	m := handlesRE.FindStringSubmatch(out)
	if m == nil {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}
