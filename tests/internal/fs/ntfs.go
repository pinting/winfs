// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package fs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"winvol.test/internal/hostexec"
	"winvol.test/internal/image"
	"winvol.test/internal/report"
)

// NTFS: made by ntfs-3g's mkntfs/ntfscp, checked by ntfsfix, read by 7-Zip (an NTFS reader
// independent of ntfs-3g).
type NTFS struct{}

func init() { register(NTFS{}) }

func (NTFS) Name() string    { return "ntfs" }
func (NTFS) Windows() string { return "NTFS" }
func (NTFS) Caps() Caps {
	return Caps{Journaled: true, ACLs: true, Streams: true, Sparse: true, HostFiles: true, PagingFiles: true, Trim: true}
}

func (NTFS) Mkfs(img string, size int64, label string, sector int, files image.Files) error {
	if err := image.Sparse(img, size); err != nil {
		return err
	}
	if _, err := hostexec.Must(nil, "mkntfs", "-F", "-Q", "-q", "-s", strconv.Itoa(sector), "-L", label, img); err != nil {
		return err
	}
	for name, data := range files {
		tmp := img + ".src"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return err
		}
		_, err := hostexec.Must(nil, "ntfscp", "-f", img, tmp, name)
		os.Remove(tmp)
		if err != nil {
			return err
		}
	}
	return nil
}

func (NTFS) Check(img string) (bool, string, error) {
	r, err := hostexec.Run(nil, 0, "ntfsfix", "-n", img)
	if err != nil {
		return false, "", err
	}
	out := r.Output()
	return r.Code == 0 && !strings.Contains(strings.ToLower(out), "corrupt"), out, nil
}

// as512 gives 7-Zip, which only reads NTFS with 512-byte sectors, a copy of a large-sector
// image whose boot sector describes the same layout in 512-byte units (everything else in
// NTFS is addressed in clusters or bytes, and fixups always use a 512-byte stride).
func as512(img string) (string, bool, error) {
	bs, err := image.ReadAt(img, 0, 512)
	if err != nil {
		return "", false, err
	}
	if string(bs[3:11]) != "NTFS    " {
		return "", false, fmt.Errorf("%s: no NTFS boot sector", img)
	}
	bps := int(binary.LittleEndian.Uint16(bs[11:]))
	if bps == 512 {
		return img, false, nil
	}
	k := bps / 512
	spc := int(bs[13])
	if spc > 0x80 {
		spc = 1 << (256 - spc)
	}
	nspc := spc * k
	binary.LittleEndian.PutUint16(bs[11:], 512)
	if nspc <= 0x80 {
		bs[13] = byte(nspc)
	} else {
		bits := 0
		for 1<<bits < nspc {
			bits++
		}
		bs[13] = byte(256 - bits)
	}
	binary.LittleEndian.PutUint64(bs[40:], binary.LittleEndian.Uint64(bs[40:])*uint64(k))
	tmp := img + ".512"
	if _, err := hostexec.Must(nil, "cp", "--reflink=auto", "--sparse=always", img, tmp); err != nil {
		return "", false, err
	}
	return tmp, true, image.WriteAt(tmp, 0, bs)
}

func (NTFS) Read(img, work string) (image.Tree, error) {
	out := filepath.Join(work, filepath.Base(img)+"_x")
	_ = os.RemoveAll(out)
	if err := os.MkdirAll(out, 0o755); err != nil {
		return nil, err
	}
	defer os.RemoveAll(out)
	src, tmp, err := as512(img)
	if err != nil {
		return nil, err
	}
	if tmp {
		defer os.Remove(src)
	}
	r, err := hostexec.Run(nil, 0, "7z", "x", "-y", "-snl", "-o"+out, src)
	if err != nil {
		return nil, err
	}
	if r.Code != 0 {
		return nil, fmt.Errorf("7z couldn't extract %s: %s", img, report.Tail(r.Output(), 1500))
	}
	// 7-Zip shows NTFS metadata as [SYSTEM] and $-files; drop them
	ents, _ := os.ReadDir(out)
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, "$") || strings.HasPrefix(n, "[") || n == "System Volume Information" {
			_ = os.RemoveAll(filepath.Join(out, n))
		}
	}
	return image.HashTree(out)
}

func (NTFS) VerifyLayout(read func(off, n int64) ([]byte, error), size int64, sector int) error {
	boot, err := read(0, int64(sector))
	if err != nil {
		return err
	}
	if string(boot[3:11]) != "NTFS    " {
		return fmt.Errorf("no NTFS boot sector at the start")
	}
	// NTFS keeps a copy of its boot sector in the volume's last sector
	backup, err := read(size-int64(sector), int64(sector))
	if err != nil {
		return err
	}
	if !bytes.Equal(backup[:512], boot[:512]) {
		return fmt.Errorf("the backup boot sector in the volume's last sector isn't the boot sector")
	}
	return nil
}

const ntfsLogResize = "CHKDSK is adjusting the size of the log file."

var ntfsChkdskNormal = []*regexp.Regexp{
	regexp.MustCompile(`^The specified object was not found\.$`),
	// no VSS on our volumes
	regexp.MustCompile(`^The shadow copy provider had an unexpected error while trying to process the specified operation\.$`),
	regexp.MustCompile(`^Stage \d: Examining (basic file system structure|file name linkage|security descriptors) \.\.\.$`),
	regexp.MustCompile(`^\d+ (file records|large file records|bad file records|index entries|unindexed files|reparse records|data files) (processed|scanned|recovered to lost and found)\.$`),
	regexp.MustCompile(`^(File|Index|Security descriptor) verification completed\.$`),
	regexp.MustCompile(`^\d+ (unindexed files recovered to (lost and found|original directory))\.$`),
	regexp.MustCompile(regexp.QuoteMeta(ntfsLogResize)),
	regexp.MustCompile(`^Windows has checked the file system and found problems\.$`),
	regexp.MustCompile(`^Please run chkdsk /scan to find the problems and queue them for repair\.$`),
	regexp.MustCompile(`^\d+ KB (total disk space|in \d+ files|in \d+ indexes|in bad sectors|in use by the system|occupied by the log file|available on disk)\.$`),
	regexp.MustCompile(`^\d+ bytes in each allocation unit\.$`),
	regexp.MustCompile(`^\d+ (total )?allocation units (on disk|available on disk)\.$`),
}

// ChkdskTolerates: mkntfs (ntfs-3g) makes a smaller $LogFile than Windows wants; a read-only
// chkdsk reports the resize it would do as a problem. Accept it only if every other line is
// a normal one.
func (NTFS) ChkdskTolerates(out string) (bool, string) {
	if !strings.Contains(out, ntfsLogResize) || !strings.Contains(out, "CHKDSK_RC=3") {
		return false, ""
	}
	var odd []string
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) != "" && !normalLine(l, ntfsChkdskNormal) {
			odd = append(odd, l)
		}
	}
	if len(odd) > 0 {
		return false, fmt.Sprintf("unexpected lines: %q", odd[:min(len(odd), 10)])
	}
	return true, "only the $LogFile size differs (an ntfs-3g-made volume); accepted"
}
