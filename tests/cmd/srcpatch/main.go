// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Command srcpatch adapts third-party test sources that tests/thirdparty/fetch-fstests.sh
// downloads, so they build with MinGW-w64 and run on Python 3:
//
//	srcpatch winfstest DIR WINERROR_H   winfstest (secfs.tar.gz's winfstest/): MSVC-only
//	                                    constructs, error names MinGW lacks, Python 2 -> 3
//	srcpatch fsx FSX_C                  WinFsp's fsx: MinGW-w64's signal type and errno mapping
package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func main() {
	var err error
	switch {
	case len(os.Args) == 4 && os.Args[1] == "winfstest":
		err = winfstest(os.Args[2], os.Args[3])
	case len(os.Args) == 3 && os.Args[1] == "fsx":
		err = fsx(os.Args[2])
	default:
		fmt.Fprintln(os.Stderr, "usage: srcpatch winfstest DIR WINERROR_H | fsx FSX_C")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "srcpatch:", err)
		os.Exit(1)
	}
}

// edit rewrites a file with fn.
func edit(path string, fn func(string) (string, error)) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	s, err := fn(string(b))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return os.WriteFile(path, []byte(s), 0o644)
}

// replaceOnce replaces old, which must occur exactly once (else upstream changed).
func replaceOnce(s, old, new string) (string, error) {
	if n := strings.Count(s, old); n != 1 {
		return s, fmt.Errorf("%q occurs %d times, expected once", old, n)
	}
	return strings.Replace(s, old, new, 1), nil
}

var (
	errRef = regexp.MustCompile(`ERR\((\w+)\)`)
	define = regexp.MustCompile(`#define\s+(\w+)`)

	// Python 2 -> 3, for the few constructs winfstest's harness and tests use
	py3 = []struct {
		re   *regexp.Regexp
		repl string
	}{
		{regexp.MustCompile(`(?m)^(\s*)print >>sys\.stderr, (.*)$`), "${1}print(${2}, file=sys.stderr)"},
		{regexp.MustCompile(`(?m)^(\s*)print >>sys\.stderr$`), "${1}print(file=sys.stderr)"},
		{regexp.MustCompile(`(?m)^(\s*)print (.+)$`), "${1}print(${2})"},
		{regexp.MustCompile(`except (\w+(?:\.\w+)*), (\w+):`), "except ${1} as ${2}:"},
		{regexp.MustCompile(`\bxrange\(`), "range("},
	}
)

func port(s string) string {
	for _, r := range py3 {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

func winfstest(dir, winerrorH string) error {
	// MSVC's L#x token pasting, wcstoull
	if err := edit(filepath.Join(dir, "winfstest.c"), func(c string) (string, error) {
		c = strings.ReplaceAll(c, "{ L#n,", "{ WL_WIDEN(#n),")
		c, err := replaceOnce(c, "#define SYM(n)", "#define WL_WIDEN2(x) L##x\n#define WL_WIDEN(x) WL_WIDEN2(x)\n#define SYM(n)")
		return regexp.MustCompile(`\bwcstoull\(`).ReplaceAllString(c, "_wcstoui64("), err
	}); err != nil {
		return err
	}
	// error names MinGW-w64's winerror.h doesn't define
	h, err := os.ReadFile(winerrorH)
	if err != nil {
		return err
	}
	defined := map[string]bool{}
	for _, m := range define.FindAllStringSubmatch(string(h), -1) {
		defined[m[1]] = true
	}
	if err := edit(filepath.Join(dir, "winerror.i"), func(s string) (string, error) {
		var keep []string
		for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
			if m := errRef.FindStringSubmatch(l); m != nil && !defined[m[1]] {
				continue
			}
			keep = append(keep, l)
		}
		return strings.Join(keep, "\n") + "\n", nil
	}); err != nil {
		return err
	}
	if err := edit(filepath.Join(dir, "winfstest.py"), func(s string) (string, error) {
		return replaceOnce(port(s), "stdin=subprocess.PIPE, stdout=subprocess.PIPE)",
			"stdin=subprocess.PIPE, stdout=subprocess.PIPE, universal_newlines=True)")
	}); err != nil {
		return err
	}
	return filepath.WalkDir(filepath.Join(dir, "t"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".t") {
			return err
		}
		return edit(p, func(s string) (string, error) { return port(s), nil })
	})
}

// fsx: MinGW-w64 has getopt_long and its own name for _crt_signal_t; UCRT's internal errno
// mapping isn't exported (only error messages use it).
func fsx(path string) error {
	return edit(path, func(s string) (string, error) {
		var err error
		for _, r := range [][2]string{
			{"(_crt_signal_t)func", "(__p_sig_fn_t)func"},
			{"\tvoid __cdecl __acrt_errno_map_os_error(unsigned long const oserrno);\n" +
				"\t__acrt_errno_map_os_error(0 == err ? GetLastError() : err);", "\t(void)err;\n\terrno = EIO;"},
			{"static inline int getopt_long(int argc, char **argv, char *optstring,\n" +
				"    const struct option *longopts, int *longindex)\n{\n    return getopt(argc, argv, optstring);\n}\n", ""},
		} {
			if s, err = replaceOnce(s, r[0], r[1]); err != nil {
				return s, err
			}
		}
		return s, nil
	})
}
