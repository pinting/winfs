// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package hostexec runs host programs (cryptsetup, mkntfs, 7z, ...) with a timeout.
package hostexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"winvol.test/internal/report"
)

// Result is what a finished program left behind.
type Result struct {
	Code   int
	Stdout []byte
	Stderr []byte
}

// Output is stdout and stderr together, as text.
func (r Result) Output() string { return string(r.Stdout) + string(r.Stderr) }

// DefaultTimeout bounds every host command unless the caller says otherwise.
const DefaultTimeout = 30 * time.Minute

// Run runs argv with stdin (may be nil) and returns its result; a non-zero exit is not an error.
func Run(stdin []byte, timeout time.Duration, argv ...string) (Result, error) {
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	res := Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee) && ctx.Err() == nil:
		res.Code = ee.ExitCode()
	case ctx.Err() != nil:
		return res, fmt.Errorf("%s: timed out after %s", argv[0], timeout)
	default:
		return res, fmt.Errorf("%s: %w", argv[0], err)
	}
	return res, nil
}

// Must runs argv and fails unless it exits with 0.
func Must(stdin []byte, argv ...string) (Result, error) {
	r, err := Run(stdin, 0, argv...)
	if err != nil {
		return r, err
	}
	if r.Code != 0 {
		return r, fmt.Errorf("%s failed (%d): %s%s", strings.Join(argv, " "), r.Code, string(r.Stderr),
			report.Tail(string(r.Stdout), 2000))
	}
	return r, nil
}
