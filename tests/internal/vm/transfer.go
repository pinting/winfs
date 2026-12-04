// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package vm

import (
	"archive/zip"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"winvol.test/internal/image"
)

// Files go to the guest over HTTP: the guest fetches them from QEMU's user-network host
// address (10.0.2.2), which reaches the host's loopback interface.

type fileServer struct {
	mu    sync.Mutex
	files map[string]string // URL name -> host path
	port  int
}

var (
	serverOnce sync.Once
	server     *fileServer
	serverErr  error
)

func files() (*fileServer, error) {
	serverOnce.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			serverErr = err
			return
		}
		server = &fileServer{files: map[string]string{}, port: ln.Addr().(*net.TCPAddr).Port}
		go func() { _ = http.Serve(ln, server) }()
	})
	return server, serverErr
}

func (s *fileServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	p, ok := s.files[strings.TrimPrefix(r.URL.Path, "/")]
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, p)
}

func (s *fileServer) offer(path string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := fmt.Sprintf("f%d_%s", len(s.files), filepath.Base(path))
	s.files[name] = path
	return fmt.Sprintf("http://10.0.2.2:%d/%s", s.port, name)
}

// Push copies host files into a guest directory, checking their hashes there.
func (g *Guest) Push(dest string, paths ...string) error {
	s, err := files()
	if err != nil {
		return err
	}
	lines := []string{fmt.Sprintf("New-Item -ItemType Directory -Force %s | Out-Null", Quote(dest)), "$ErrorActionPreference='Stop'"}
	for _, p := range paths {
		h, err := image.FileSHA256(p)
		if err != nil {
			return err
		}
		name := filepath.Base(p)
		part := dest + `\` + name + ".part"
		lines = append(lines,
			fmt.Sprintf("Invoke-WebRequest -UseBasicParsing -Uri '%s' -OutFile %s", s.offer(p), Quote(part)),
			fmt.Sprintf("if ((Get-FileHash %s -Algorithm SHA256).Hash -ne '%s') { throw 'hash mismatch: %s' }", Quote(part), strings.ToUpper(h), name),
			fmt.Sprintf("Move-Item -Force %s %s", Quote(part), Quote(dest+`\`+name)))
	}
	_, err = g.MustPS(strings.Join(lines, "\n"), 30*time.Minute)
	return err
}

// PushTree replaces a guest directory with a copy of a host directory tree (sent as a zip).
func (g *Guest) PushTree(root, dest string) error {
	s, err := files()
	if err != nil {
		return err
	}
	z, err := os.CreateTemp("", "wltree-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(z.Name())
	if err := zipTree(z, root); err != nil {
		z.Close()
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	_, err = g.MustPS(fmt.Sprintf("$ErrorActionPreference='Stop'\n"+
		"Remove-Item -Recurse -Force %[2]s -ErrorAction SilentlyContinue\n"+
		"Invoke-WebRequest -UseBasicParsing -Uri '%[1]s' -OutFile 'C:\\wltree.zip'\n"+
		"Add-Type -AssemblyName System.IO.Compression.FileSystem\n"+
		"[IO.Compression.ZipFile]::ExtractToDirectory('C:\\wltree.zip', %[2]s)\n"+
		"Remove-Item 'C:\\wltree.zip'", s.offer(z.Name()), Quote(dest)), 30*time.Minute)
	return err
}

func zipTree(w io.Writer, root string) error {
	zw := zip.NewWriter(w)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		h := &zip.FileHeader{Name: filepath.ToSlash(rel), Method: zip.Deflate}
		h.SetMode(0o644)
		h.Flags |= 0x800 // UTF-8 names
		f, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(f, in)
		return err
	})
	if err != nil {
		return err
	}
	return zw.Close()
}

// Fetch reads a guest file (in base64 over WinRM, 8 MiB at a time: for results, not
// for bulk data).
func (g *Guest) Fetch(path string) ([]byte, error) {
	var out []byte
	for off := int64(0); ; {
		r, err := g.PS(fmt.Sprintf("$f = [IO.File]::Open(%s, 'Open', 'Read', 'ReadWrite, Delete')\n"+
			"$b = New-Object byte[] 8388608; [void]$f.Seek(%d, 'Begin'); $n = $f.Read($b, 0, $b.Length); $f.Close()\n"+
			"\"N=$n\"; [Convert]::ToBase64String($b, 0, $n)", Quote(path), off), 10*time.Minute)
		if err != nil {
			return nil, err
		}
		if r.Code != 0 {
			return nil, fmt.Errorf("reading %s: %s", path, strings.TrimSpace(r.Stderr))
		}
		lines := strings.SplitN(strings.TrimSpace(r.Stdout), "\n", 2)
		var n int64
		if _, err := fmt.Sscanf(strings.TrimSpace(lines[0]), "N=%d", &n); err != nil {
			return nil, fmt.Errorf("reading %s: %q", path, headOf(r.Stdout, 300))
		}
		if n == 0 {
			return out, nil
		}
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(lines[1]), ""))
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
		off += n
	}
}

func headOf(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
