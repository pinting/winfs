// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package ext4unit

// Quota limits: e2fsprogs can't set limits, so the test writes them into the user quota
// file's entry itself (the v2r1 tree: 1 KiB blocks, four levels on the id's bytes, then
// 72-byte entries after a 16-byte data block header), and the core must refuse what
// would pass them, keeping usage right (e2fsck checks it).

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// setQuotaLimits sets the block (1 KiB units) and inode hard limits of a user id
func setQuotaLimits(t *testing.T, img string, id uint32, bhard, ihard uint64) {
	t.Helper()
	out, err := exec.Command("debugfs", "-R", "blocks <3>", img).Output()
	if err != nil {
		t.Fatal(err)
	}
	var blocks []int64
	for _, f := range strings.Fields(string(out)) {
		b, err := strconv.ParseInt(f, 10, 64)
		if err == nil {
			blocks = append(blocks, b)
		}
	}
	feat, _ := exec.Command("dumpe2fs", "-h", img).CombinedOutput()
	m := regexp.MustCompile(`Block size:\s+(\d+)`).FindSubmatch(feat)
	if m == nil || len(blocks) == 0 {
		t.Fatalf("no block size or quota file blocks:\n%s", out)
	}
	bs, _ := strconv.ParseInt(string(m[1]), 10, 64)
	f, err := os.OpenFile(img, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	qoff := func(q uint32) int64 { // the image offset of quota block q
		pos := int64(q) * 1024
		return blocks[pos/bs]*bs + pos%bs
	}
	buf := make([]byte, 1024)
	blk := uint32(1)
	for depth := 0; depth < 4; depth++ {
		if _, err := f.ReadAt(buf, qoff(blk)); err != nil {
			t.Fatal(err)
		}
		idx := (id >> ((3 - depth) * 8)) & 0xff
		blk = binary.LittleEndian.Uint32(buf[idx*4:])
		if blk == 0 {
			t.Fatalf("id %d isn't in the quota tree", id)
		}
	}
	if _, err := f.ReadAt(buf, qoff(blk)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < (1024-16)/72; i++ {
		e := buf[16+i*72:]
		if binary.LittleEndian.Uint32(e) == id {
			binary.LittleEndian.PutUint64(e[8:], ihard)  // dqb_ihardlimit
			binary.LittleEndian.PutUint64(e[32:], bhard) // dqb_bhardlimit
			if _, err := f.WriteAt(buf, qoff(blk)); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("id %d isn't in its quota block", id)
}

func TestQuotaLimits(t *testing.T) {
	walker := e4walk(t)
	dir := t.TempDir()
	img := filepath.Join(dir, "q.img")
	run(t, "mkfs.ext4", "-q", "-F", "-O", "quota", img, "64M")
	script := func(name, text string) {
		t.Helper()
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(text), 0644)
		if out, err := exec.Command(walker, "-w", img, "run", p).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		fsck(t, img, name)
	}
	script("setup.txt", "mkdir d 755\ncommit\n") // uid 1000 gets its entry
	// 1 MiB, 6 inodes: the directory is one of them
	setQuotaLimits(t, img, 1000, 1024, 6)
	fsck(t, img, "setting the limits")
	script("limits.txt", strings.Join([]string{
		"create d/a 644",
		"write d/a 0 500000 1",
		"expect DQUOT",
		"write d/a 500000 1000000 2",
		"create d/b 644",
		"create d/c 644",
		"create d/e 644",
		"create d/f 644",
		"expect DQUOT",
		"create d/g 644",
		"expect DQUOT",
		"mkdir d/h 755",
		// freeing makes room again
		"trunc d/a 0",
		"unlink d/b",
		"create d/g 644",
		"write d/g 0 900000 3",
		// root isn't limited
		"chown d/g 0 0",
		"write d/g 900000 3000000 4",
		"",
	}, "\n"))
	tr := walkImage(t, walker, 0, img)
	if g := tr["d/g"]; g == nil || g.Size != 3900000 {
		t.Fatalf("d/g: %+v", g)
	}
}
