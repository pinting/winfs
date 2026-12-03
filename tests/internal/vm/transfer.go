// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package vm

import (
	"archive/zip"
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
