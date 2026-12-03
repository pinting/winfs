// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

package winrm

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// The command line stays short and fixed: the script itself arrives on stdin (base64 of
// UTF-8), so its length and characters don't matter.
const loader = "$s = [Console]::In.ReadToEnd(); " +
	"Invoke-Expression ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s.Trim())))"

// EncodedCommand returns PowerShell's -EncodedCommand form of script (UTF-16LE, base64).
func EncodedCommand(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// PSResult is a finished PowerShell script: its exit code (1 if the last statement failed),
// its output, and its error stream (PowerShell's CLIXML decoded to the error messages).
type PSResult struct {
	Code   int
	Stdout string
	Stderr string
}

// PowerShell runs script in a fresh powershell.exe and waits up to timeout.
func (c *Client) PowerShell(script string, timeout time.Duration) (PSResult, error) {
	script = "$ProgressPreference='SilentlyContinue'\n" + script
	stdin := []byte(base64.StdEncoding.EncodeToString([]byte(script)) + "\r\n")
	out, err := c.Run("powershell", []string{"-NoProfile", "-NonInteractive", "-EncodedCommand", EncodedCommand(loader)},
		stdin, timeout)
	res := PSResult{Code: out.ExitCode, Stdout: strings.ToValidUTF8(string(out.Stdout), "�"),
		Stderr: cleanCLIXML(strings.ToValidUTF8(string(out.Stderr), "�"))}
	return res, err
}

var (
	clixmlError = regexp.MustCompile(`(?s)<S S="Error">(.*?)</S>`)
	clixmlEsc   = regexp.MustCompile(`_x([0-9A-Fa-f]{4})_`)
)

// cleanCLIXML turns PowerShell's serialized error stream into plain text; streams of
// progress records only become empty.
func cleanCLIXML(s string) string {
	if !strings.HasPrefix(s, "#< CLIXML") {
		return s
	}
	var b strings.Builder
	for _, m := range clixmlError.FindAllStringSubmatch(s, -1) {
		b.WriteString(m[1])
	}
	t := clixmlEsc.ReplaceAllStringFunc(b.String(), func(e string) string {
		v, _ := strconv.ParseUint(e[2:6], 16, 16)
		return string(rune(v))
	})
	r := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`, "&apos;", "'")
	return strings.TrimSpace(r.Replace(t))
}
