// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Command wlvm controls the Windows 11 test VM: PowerShell in the guest over WinRM, QEMU
// over QMP (state, keys, screenshots, power), and the host audit.
//
//	wlvm ps [--wait N] [SCRIPT]    run PowerShell in the guest (--wait: until WinRM answers)
//	wlvm status | kvm              QEMU's run state, KVM acceleration
//	wlvm key [QCODE] | combo QCODE...  | type TEXT
//	wlvm screen [--out F] [--no-ocr]   screendump (and OCR with tesseract)
//	wlvm powerdown | quit | qmp COMMAND [JSON]
//	wlvm audit                     /dev/kvm runs guest code; tools and firmware installed
//	wlvm attach ID IMAGE | detach ID   hot-plug test disks by hand
//	wlvm push DIR FILE...          copy files into the guest
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/png"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"winvol.test/internal/kvmaudit"
	"winvol.test/internal/qmp"
	"winvol.test/internal/vm"
	"winvol.test/internal/winrm"
)

const usage = `usage: wlvm [--sock QMP_SOCKET] COMMAND [ARGS]

  ps [--wait N] [SCRIPT]       run PowerShell in the guest (SCRIPT "-" reads stdin); --wait N
                               first waits up to N seconds for WinRM to answer
  status | kvm                 QEMU's run state | KVM acceleration
  key [QCODE]                  press a key (default spc)
  combo QCODE...               press keys together (e.g. ctrl alt delete)
  type TEXT                    type text (US layout)
  screen [--out F] [--no-ocr]  save a screendump (PPM) and OCR it with tesseract
  powerdown | quit             ACPI power button | stop QEMU at once
  qmp COMMAND [JSON]           any QMP command (e.g. system_reset, cont, query-block)
  audit                        check /dev/kvm and the host's tools and firmware
  attach [--nvme] [--removable] [--sector N] [--ro] ID IMAGE
                               hot-plug IMAGE as test disk ID (USB storage, or NVMe)
  detach ID                    unplug test disk ID (a surprise removal for the guest)
  push DIR FILE...             copy host files into a guest directory (hashes checked)
`

var (
	endpoint = envOr("WLVM_ENDPOINT", "http://127.0.0.1:5985/wsman")
	user     = envOr("WLVM_USER", "admin")
	password = envOr("WLVM_PASSWORD", "KvmTest123!")
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	exe, _ := os.Executable()
	defSock := filepath.Join(filepath.Dir(exe), "..", "vm", "qmp.sock")
	sock := flag.String("sock", defSock, "QEMU's QMP socket")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	code, err := run(*sock, flag.Arg(0), flag.Args()[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "wlvm:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func run(sock, cmd string, args []string) (int, error) {
	switch cmd {
	case "ps":
		return ps(args)
	case "audit":
		failures := kvmaudit.Audit(os.Stdout)
		if len(failures) > 0 {
			fmt.Fprintln(os.Stderr, "\naudit FAILED:")
			for _, f := range failures {
				fmt.Fprintln(os.Stderr, "  -", f)
			}
			return 1, nil
		}
		fmt.Println("audit passed")
		return 0, nil
	case "status":
		return 0, printQMP(sock, "query-status", nil)
	case "kvm":
		return 0, printQMP(sock, "query-kvm", nil)
	case "powerdown":
		return 0, printQMP(sock, "system_powerdown", nil)
	case "quit":
		return 0, printQMP(sock, "quit", nil)
	case "key":
		k := "spc"
		if len(args) > 0 {
			k = args[0]
		}
		return 0, sendKeys(sock, k)
	case "combo":
		if len(args) == 0 {
			return 2, errors.New("combo needs key codes")
		}
		return 0, sendKeys(sock, args...)
	case "type":
		if len(args) != 1 {
			return 2, errors.New("type needs one argument")
		}
		return 0, typeText(sock, args[0])
	case "screen":
		return 0, screen(sock, args)
	case "attach":
		fs := flag.NewFlagSet("attach", flag.ContinueOnError)
		nvme := fs.Bool("nvme", false, "an NVMe disk instead of USB storage")
		removable := fs.Bool("removable", false, "USB: the removable-media bit")
		sector := fs.Int("sector", 512, "logical sector size")
		ro := fs.Bool("ro", false, "write-protected")
		if err := fs.Parse(args); err != nil || fs.NArg() != 2 {
			return 2, errors.New("attach needs an id and an image")
		}
		img, err := filepath.Abs(fs.Arg(1))
		if err != nil {
			return 1, err
		}
		m := vm.New(filepath.Dir(sock), os.TempDir())
		return 0, m.Attach(fs.Arg(0), img, vm.DiskOpts{NVMe: *nvme, Removable: *removable, Sector: *sector, ReadOnly: *ro})
	case "detach":
		if len(args) != 1 {
			return 2, errors.New("detach needs an id")
		}
		return 0, vm.New(filepath.Dir(sock), os.TempDir()).Detach(args[0])
	case "push":
		if len(args) < 2 {
			return 2, errors.New("push needs a guest directory and files")
		}
		return 0, vm.New(filepath.Dir(sock), os.TempDir()).Guest.Push(args[0], args[1:]...)
	case "qmp":
		if len(args) < 1 || len(args) > 2 {
			return 2, errors.New("qmp needs a command and optionally its arguments as JSON")
		}
		var a qmp.Args
		if len(args) == 2 {
			if err := json.Unmarshal([]byte(args[1]), &a); err != nil {
				return 2, fmt.Errorf("arguments: %w", err)
			}
		}
		return 0, printQMP(sock, args[0], a)
	}
	return 2, fmt.Errorf("unknown command %q (wlvm --help)", cmd)
}

func ps(args []string) (int, error) {
	fs := flag.NewFlagSet("ps", flag.ContinueOnError)
	wait := fs.Int("wait", 0, "wait up to N seconds for WinRM to answer")
	timeout := fs.Duration("timeout", 30*time.Minute, "how long the script may run")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	c := winrm.New(endpoint, user, password)
	if *wait > 0 {
		if !waitWinRM(c, time.Duration(*wait)*time.Second) {
			return 1, fmt.Errorf("WinRM didn't answer within %ds", *wait)
		}
		if fs.NArg() == 0 {
			return 0, nil
		}
	}
	if fs.NArg() != 1 {
		return 2, errors.New("ps needs a script (or --wait)")
	}
	script := fs.Arg(0)
	if script == "-" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return 1, err
		}
		script = string(b)
	}
	res, err := c.PowerShell(script, *timeout)
	os.Stdout.WriteString(res.Stdout)
	os.Stderr.WriteString(res.Stderr)
	return res.Code, err
}

// waitWinRM polls until a trivial script runs (each attempt bounded: a booting guest may
// accept the connection and not answer).
func waitWinRM(c *winrm.Client, limit time.Duration) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		done := make(chan bool, 1)
		go func() {
			res, err := c.PowerShell("Write-Output WINRM_OK", 10*time.Second)
			done <- err == nil && res.Code == 0 && strings.Contains(res.Stdout, "WINRM_OK")
		}()
		select {
		case ok := <-done:
			if ok {
				return true
			}
		case <-time.After(15 * time.Second):
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

func printQMP(sock, name string, args qmp.Args) error {
	if _, err := os.Stat(sock); err != nil {
		return fmt.Errorf("QMP socket %s not found (is the VM running?)", sock)
	}
	var out any
	if err := qmp.Call(sock, name, args, &out); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
	return nil
}

func sendKeys(sock string, codes ...string) error {
	keys := make([]map[string]string, len(codes))
	for i, k := range codes {
		keys[i] = map[string]string{"type": "qcode", "data": k}
	}
	return qmp.Call(sock, "send-key", qmp.Args{"keys": keys}, nil)
}

// qcodes of the US layout's punctuation: the key, and whether it is shifted.
var punct = map[rune]struct {
	code  string
	shift bool
}{
	' ': {"spc", false}, '\n': {"ret", false}, '\t': {"tab", false},
	'-': {"minus", false}, '_': {"minus", true}, '=': {"equal", false}, '+': {"equal", true},
	'[': {"bracket_left", false}, '{': {"bracket_left", true}, ']': {"bracket_right", false}, '}': {"bracket_right", true},
	';': {"semicolon", false}, ':': {"semicolon", true}, '\'': {"apostrophe", false}, '"': {"apostrophe", true},
	',': {"comma", false}, '<': {"comma", true}, '.': {"dot", false}, '>': {"dot", true},
	'/': {"slash", false}, '?': {"slash", true}, '\\': {"backslash", false}, '|': {"backslash", true},
	'`': {"grave_accent", false}, '~': {"grave_accent", true},
	'!': {"1", true}, '@': {"2", true}, '#': {"3", true}, '$': {"4", true}, '%': {"5", true},
	'^': {"6", true}, '&': {"7", true}, '*': {"8", true}, '(': {"9", true}, ')': {"0", true},
}

func typeText(sock, text string) error {
	// one session for the whole text: QEMU serves one QMP client at a time
	q, err := qmp.Dial(sock)
	if err != nil {
		return err
	}
	defer q.Close()
	for _, r := range text {
		var codes []string
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			codes = []string{string(r)}
		case r >= 'A' && r <= 'Z':
			codes = []string{"shift", string(unicode.ToLower(r))}
		default:
			p, ok := punct[r]
			if !ok {
				return fmt.Errorf("can't type %q", r)
			}
			codes = []string{p.code}
			if p.shift {
				codes = []string{"shift", p.code}
			}
		}
		keys := make([]map[string]string, len(codes))
		for i, k := range codes {
			keys[i] = map[string]string{"type": "qcode", "data": k}
		}
		if _, err := q.Cmd("send-key", qmp.Args{"keys": keys}); err != nil {
			return err
		}
		time.Sleep(30 * time.Millisecond)
	}
	fmt.Printf("typed %d characters\n", len([]rune(text)))
	return nil
}

func screen(sock string, args []string) error {
	fs := flag.NewFlagSet("screen", flag.ContinueOnError)
	out := fs.String("out", filepath.Join(os.TempDir(), "vm_screen.png"), "where to save the screendump (.png or .ppm)")
	noOCR := fs.Bool("no-ocr", false, "don't run tesseract")
	if err := fs.Parse(args); err != nil {
		return err
	}
	abs, _ := filepath.Abs(*out)
	asPNG := strings.HasSuffix(abs, ".png")
	dump := abs
	if asPNG {
		dump = strings.TrimSuffix(abs, ".png") + ".ppm"
	}
	if err := qmp.Call(sock, "screendump", qmp.Args{"filename": dump}, nil); err != nil {
		return err
	}
	if asPNG {
		err := ppmToPNG(dump, abs)
		os.Remove(dump)
		if err != nil {
			return err
		}
	}
	st, err := os.Stat(abs)
	if err != nil {
		return err
	}
	fmt.Printf("saved screendump: %s (%d bytes)\n", abs, st.Size())
	if *noOCR {
		return nil
	}
	text, err := exec.Command("tesseract", abs, "stdout", "--psm", "6").Output()
	if err != nil {
		return fmt.Errorf("tesseract: %w", err)
	}
	fmt.Println("--- OCR ---")
	fmt.Println(strings.TrimSpace(string(text)))
	return nil
}

// ppmToPNG converts QEMU's screendump (binary PPM, P6, maxval 255) to PNG.
func ppmToPNG(in, out string) error {
	b, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	var w, h, maxval int
	var hdr int
	fields := 0
	for i := 2; i < len(b) && fields < 3; {
		for i < len(b) && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
			i++
		}
		if i < len(b) && b[i] == '#' {
			for i < len(b) && b[i] != '\n' {
				i++
			}
			continue
		}
		n := 0
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			n = n*10 + int(b[i]-'0')
			i++
		}
		switch fields {
		case 0:
			w = n
		case 1:
			h = n
		case 2:
			maxval = n
		}
		fields++
		hdr = i + 1
	}
	if !bytes.HasPrefix(b, []byte("P6")) || maxval != 255 || w <= 0 || h <= 0 || len(b) < hdr+3*w*h {
		return fmt.Errorf("%s isn't a PPM screendump", in)
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	px := b[hdr:]
	for i := 0; i < w*h; i++ {
		img.Pix[4*i], img.Pix[4*i+1], img.Pix[4*i+2], img.Pix[4*i+3] = px[3*i], px[3*i+1], px[3*i+2], 255
	}
	f, err := os.Create(out)
	if err != nil {
		return err
	}
	if err := png.Encode(f, img); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
