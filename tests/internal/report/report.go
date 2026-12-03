// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Package report writes the suite's progress log: one timestamped line per event.
package report

import (
	"fmt"
	"os"
	"sync"
	"time"
)

var mu sync.Mutex

// Logf prints a timestamped line to standard output.
func Logf(format string, args ...any) {
	mu.Lock()
	defer mu.Unlock()
	fmt.Fprintf(os.Stdout, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
}

// Tail returns at most the last n bytes of s (for error messages that quote long output).
func Tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// Head returns at most the first n bytes of s.
func Head(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
