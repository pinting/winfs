// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package luks

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"syscall"

	"winvol.test/internal/hostexec"
	"winvol.test/internal/image"
)

// LUKS2 header surgery: rewrite the JSON metadata of a container (with a valid checksum),
// to make headers cryptsetup itself wouldn't write.

func readHdr(path string, off int64) ([]byte, error) {
	b, err := image.ReadAt(path, off, 4096)
	if err != nil {
		return nil, err
	}
	size := int64(binary.BigEndian.Uint64(b[8:16]))
	return image.ReadAt(path, off, size)
}

func writeHdr(path string, off int64, area []byte) error {
	for i := 448; i < 512; i++ {
		area[i] = 0
	}
	h := sha256.Sum256(area)
	copy(area[448:], h[:])
	return image.WriteAt(path, off, area)
}

// HeaderSize is the size of a LUKS2 binary header plus its JSON area (the secondary header
// follows the primary at this offset).
func HeaderSize(path string) (int64, error) {
	b, err := image.ReadAt(path, 0, 16)
	if err != nil {
		return 0, err
	}
	return int64(binary.BigEndian.Uint64(b[8:16])), nil
}

// RewriteJSON applies edit to the JSON metadata of both LUKS2 headers and bumps their
// sequence numbers.
func RewriteJSON(path string, edit func(md map[string]any)) error {
	return Rewrite(path, Rewriting{Edit: edit})
}

// Rewriting says how Rewrite changes LUKS2 headers.
type Rewriting struct {
	Edit      func(md map[string]any) // changes the metadata
	Raw       []byte                  // or: the JSON area's new text, verbatim (may be invalid JSON)
	Secondary bool                    // only the secondary header (an interrupted update)
	SeqBump   uint64                  // added to the sequence number (default 1)
	Label     *string                 // a new label in the binary header
}

// Rewrite rewrites the JSON area (and maybe the label) of LUKS2 headers, with valid checksums.
func Rewrite(path string, r Rewriting) error {
	size, err := HeaderSize(path)
	if err != nil {
		return err
	}
	if r.SeqBump == 0 {
		r.SeqBump = 1
	}
	offs := []int64{0, size}
	if r.Secondary {
		offs = offs[1:]
	}
	for _, off := range offs {
		area, err := readHdr(path, off)
		if err != nil {
			return err
		}
		out := r.Raw
		if out == nil {
			text := area[4096:]
			if i := bytes.IndexByte(text, 0); i >= 0 {
				text = text[:i]
			}
			var md map[string]any
			if err := json.Unmarshal(text, &md); err != nil {
				return fmt.Errorf("%s: header at %d: %w", path, off, err)
			}
			if r.Edit != nil {
				r.Edit(md)
			}
			out, _ = json.Marshal(md)
		}
		if int64(len(out)) >= size-4096 {
			return fmt.Errorf("rewritten JSON too big")
		}
		copy(area[4096:], out)
		clear(area[4096+len(out):])
		binary.BigEndian.PutUint64(area[16:24], binary.BigEndian.Uint64(area[16:24])+r.SeqBump)
		if r.Label != nil {
			clear(area[24:72])
			copy(area[24:72], *r.Label)
		}
		if err := writeHdr(path, off, area); err != nil {
			return err
		}
	}
	return nil
}

// Corrupt overwrites n bytes at off with random bytes.
func Corrupt(path string, off int64, n int) error {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return image.WriteAt(path, off, b)
}

// Wipe zeroes length bytes at off.
func Wipe(path string, off, length int64) error {
	return image.WriteAt(path, off, make([]byte, length))
}

// Obj is a JSON object inside the metadata (for edits).
func Obj(md map[string]any, path ...string) map[string]any {
	cur := md
	for _, p := range path {
		next, ok := cur[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[p] = next
		}
		cur = next
	}
	return cur
}

// VolumeKeyOf is the container's volume key as cryptsetup recovers it with a passphrase
// (header: a detached header, or "").
func VolumeKeyOf(path string, pass []byte, header string) ([]byte, error) {
	args := []string{"cryptsetup", "luksDump", "--dump-volume-key", "--batch-mode", "--key-file", "-"}
	if header != "" {
		args = append(args, "--header", header)
	}
	r, err := hostexec.Must(pass, append(args, path)...)
	if err != nil {
		return nil, err
	}
	m := regexp.MustCompile(`(?:MK|Volume key) dump:\s*((?:[0-9a-f]{2}\s+)+)`).FindStringSubmatch(r.Output() + "\n")
	if m == nil {
		return nil, fmt.Errorf("no volume key in cryptsetup's output:\n%s", r.Output())
	}
	var key []byte
	for _, h := range strings.Fields(m[1]) {
		var v byte
		fmt.Sscanf(h, "%02x", &v)
		key = append(key, v)
	}
	return key, nil
}

// KeyFind is where a 16-byte piece of a key was found in a memory dump.
type KeyFind struct {
	Piece  int
	Offset int64
}

// FindKeys searches a memory dump for the 16-byte pieces of each key (an AES key schedule
// starts with the key itself, so schedules are found too). It returns the finds per key name
// and hex dumps around the first few.
func FindKeys(dump string, keys map[string][]byte) (map[string][]KeyFind, []string, error) {
	f, err := os.Open(dump)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	// an 8 GiB guest's memory: map it rather than read it
	data, err := syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, nil, err
	}
	defer syscall.Munmap(data)
	found := map[string][]KeyFind{}
	var context []string
	for name, key := range keys {
		for i := 0; i+16 <= len(key); i += 16 {
			piece := key[i : i+16]
			for pos := 0; len(found[name]) < 16; {
				j := bytes.Index(data[pos:], piece)
				if j < 0 {
					break
				}
				at := pos + j
				found[name] = append(found[name], KeyFind{i / 16, int64(at)})
				if len(context) < 8 {
					a := max(0, at&^15-96)
					var rows []string
					for r := a; r < a+224 && r+16 <= len(data); r += 16 {
						rows = append(rows, fmt.Sprintf("  %#012x: % x", r, data[r:r+16]))
					}
					context = append(context, fmt.Sprintf("%s piece %d at %#x:\n%s", name, i/16, at, strings.Join(rows, "\n")))
				}
				pos = at + 1
			}
		}
	}
	return found, context, nil
}
