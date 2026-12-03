// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package nbdcache

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// qemuIO runs qemu-io commands against the server, as QEMU's NBD client.
// cache: writethrough (every write FUA), writeback (flushes when it closes), unsafe (never flushes).
func qemuIO(t *testing.T, sock, cache string, cmds ...string) string {
	args := []string{"-f", "raw", "-t", cache}
	for _, c := range cmds {
		args = append(args, "-c", c)
	}
	args = append(args, "nbd+unix:///?socket="+sock)
	out, err := exec.Command("qemu-io", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("qemu-io %v: %v\n%s", cmds, err, out)
	}
	return string(out)
}

// connected runs qemu-io commands in a session that stays connected (with cache=unsafe; QEMU
// still flushes when it disconnects), waits until the server has seen the writes, and returns
// a function that ends the session.
func connected(t *testing.T, s *Server, sock string, writes int, cmds ...string) func() {
	cmd := exec.Command("qemu-io", "-f", "raw", "-t", "unsafe", "nbd+unix:///?socket="+sock)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	want := s.Stats().Writes + writes
	for _, c := range cmds {
		if _, err := io.WriteString(in, c+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(10 * time.Second); s.Stats().Writes < want; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the writes didn't arrive: %+v", s.Stats())
		}
	}
	return func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
}

func setup(t *testing.T) (string, *Server) {
	if _, err := exec.LookPath("qemu-io"); err != nil {
		t.Skip("no qemu-io")
	}
	dir := t.TempDir()
	img := filepath.Join(dir, "disk.img")
	if err := os.WriteFile(img, make([]byte, 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := Start(img, filepath.Join(dir, "nbd.sock"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return img, s
}

func region(t *testing.T, img string, off, n int) []byte {
	b, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	return b[off : off+n]
}

// Unflushed writes are read back but aren't durable; a flush makes them durable; a power
// cut loses what wasn't flushed (p=0) or applies it (p=1); FUA writes are durable at once.
func TestCacheSemantics(t *testing.T) {
	img, s := setup(t)
	sock := filepath.Join(filepath.Dir(img), "nbd.sock")
	qemuIO(t, sock, "writeback", "write -P 0xaa 0 64k", "flush")
	end := connected(t, s, sock, 1, "write -P 0xbb 0 64k")
	st := s.Stats()
	if st.Flushes < 1 || st.FUAWrites != 0 || st.PendingAtoms != 16 {
		t.Fatalf("stats after write/flush/write: %+v", st)
	}
	if !bytes.Equal(region(t, img, 0, 65536), bytes.Repeat([]byte{0xaa}, 65536)) {
		t.Fatal("the image doesn't hold the flushed data (or holds the unflushed)")
	}
	res := s.Crash(1, 0)
	end()
	if res.Dropped != 16 || res.Applied != 0 || res.K != "idle" {
		t.Fatalf("crash: %+v", res)
	}
	if !bytes.Equal(region(t, img, 0, 65536), bytes.Repeat([]byte{0xaa}, 65536)) {
		t.Fatal("a dropped write reached the image")
	}
	s.PowerOn()
	qemuIO(t, sock, "writethrough", "write -P 0xdd 131072 4k")
	end = connected(t, s, sock, 1, "write -P 0xcc 65536 8k")
	if !bytes.Equal(region(t, img, 131072, 4096), bytes.Repeat([]byte{0xdd}, 4096)) {
		t.Fatal("a FUA write isn't durable at once")
	}
	if st := s.Stats(); st.FUAWrites != 1 {
		t.Fatalf("FUA writes: %+v", st)
	}
	res = s.Crash(2, 1)
	end()
	if res.Applied != 2 || res.Dropped != 0 {
		t.Fatalf("crash with p=1: %+v", res)
	}
	if !bytes.Equal(region(t, img, 65536, 8192), bytes.Repeat([]byte{0xcc}, 8192)) {
		t.Fatal("an applied write isn't in the image")
	}
}
