// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package fs describes the file systems the suite can test on top of a volume. Each has a
// host side, made of Linux tools and readers that are independent of Windows (to make
// images and to check what Windows wrote), and a guest side: what Windows' format and
// chkdsk call it and how a healthy chkdsk reads.
//
// Adding a file system means implementing FileSystem and registering it; the file system
// tests then run on it unchanged (file systems Windows can't format are made on the host).
package fs

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"winvol.test/internal/image"
)

// Caps are what a file system offers; tests that need a capability skip file systems
// without it.
type Caps struct {
	Journaled bool // metadata journaling: acknowledged operations survive a power cut
	ACLs      bool // security descriptors on files (access checks for other users)
	Streams   bool // named data streams
	Sparse    bool // sparse files (FSCTL_SET_ZERO_DATA deallocates)
	HostFiles bool // the host tools can put files into an image they make
	// PagingFiles: Windows can put a paging file on it (WinLUKS must refuse that)
	PagingFiles bool
	// Trim: Windows' driver sends TRIM for freed clusters on its own
	Trim bool
	// HostOnly: Windows can't format it or chkdsk it; volumes are made and checked on the host
	HostOnly bool
	// PartType: the MBR partition type plain disks use (0: 0x07, NTFS/exFAT)
	PartType byte
	// OwnVolumes: the driver finds its volumes and gives them drive letters by itself
	// (WinExt4's volume provider), so plain disks aren't given letters by the test: it
	// waits for the driver's volume and moves its letter
	OwnVolumes bool
}

// FileSystem is a file system under test.
type FileSystem interface {
	Name() string    // lower-case id: ntfs, exfat, ext4
	Windows() string // what format /FS:, the CLI and Get-Volume call it: NTFS, exFAT, ext4
	Caps() Caps

	// Mkfs makes an image of size bytes on the host, with files in its root (if Caps.HostFiles).
	Mkfs(img string, size int64, label string, sector int, files image.Files) error
	// Check runs the host's consistency checker (read-only).
	Check(img string) (ok bool, output string, err error)
	// Read returns the files of an image as the host reads them (work: scratch directory).
	Read(img, work string) (image.Tree, error)
	// VerifyLayout checks the on-disk structures at both ends of a volume of size bytes
	// (for volumes too big to read whole: read gets byte ranges).
	VerifyLayout(read func(off, n int64) ([]byte, error), size int64, sector int) error
	// ChkdskTolerates says whether a read-only chkdsk that reported problems only reported
	// ones known to be harmless for an image made by the host tools; why: a log line.
	ChkdskTolerates(output string) (ok bool, why string)
}

// ErrNoHostFiles is returned by Mkfs when the host tools can't add files.
var ErrNoHostFiles = errors.New("the host tools can't put files into this file system")

var registry = map[string]FileSystem{}

func register(f FileSystem) { registry[f.Name()] = f }

// Lookup finds a file system by name (case-insensitive).
func Lookup(name string) (FileSystem, error) {
	f, ok := registry[strings.ToLower(name)]
	if !ok {
		return nil, fmt.Errorf("unknown file system %q (known: %s)", name, strings.Join(Names(), ", "))
	}
	return f, nil
}

// Names lists the registered file systems.
func Names() []string {
	var n []string
	for k := range registry {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// Recognized is how winluks.exe reports a volume it opened with this file system on it.
func Recognized(f FileSystem, openOutput string) bool {
	return strings.Contains(openOutput, f.Windows())
}

// lines tolerated in a read-only chkdsk of a healthy volume (any file system)
var chkdskCommon = []*regexp.Regexp{
	regexp.MustCompile(`^The type of the file system is \w+\.$`),
	regexp.MustCompile(`^Volume label is `),
	regexp.MustCompile(`^WARNING!  /F parameter not specified\.$`),
	regexp.MustCompile(`^Running CHKDSK in read-only mode\.$`),
	regexp.MustCompile(`^Total duration: `),
	regexp.MustCompile(`^CHKDSK_RC=3$`),
}

func normalLine(l string, extra []*regexp.Regexp) bool {
	for _, set := range [][]*regexp.Regexp{chkdskCommon, extra} {
		for _, re := range set {
			if re.MatchString(strings.TrimSpace(l)) {
				return true
			}
		}
	}
	return false
}
