// SPDX-License-Identifier: LGPL-2.1-or-later
// Copyright (C) 2026 Dénes Tornyi

// Command wltest runs WinLUKS' integration tests in the Windows test VM.
//
//	wltest list   [selection]          what a selection would run
//	wltest run    [selection] [flags]  deploy the build and run the tests
//	wltest deploy                      copy the build into the VM, reinstall the driver
//
// Selection:
//
//	--layer luks,fs      the layers to test (default both)
//	--fs ntfs,exfat      file systems for the fs layer (default ntfs; "all": every one known)
//	--stack luks,plain   what is under the file system: WinLUKS and/or a plain disk (default luks)
//	--only L3,F2[exfat@plain],fsx    tests by ID, name or instance; --skip likewise
//
// LUKS only, no file system:  --layer luks
// A file system without LUKS: --layer fs --stack plain
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"winvol.test/internal/fs"
	"winvol.test/internal/harness"
	"winvol.test/internal/report"

	_ "winvol.test/suites/fs"
	_ "winvol.test/suites/luks"
)

func usage() {
	fmt.Fprintf(os.Stderr, "usage: wltest list|run|deploy [flags]\n\n")
	flag.PrintDefaults()
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// repoRoot walks up from the working directory to the repository (the one with vm/).
func repoRoot() (string, error) {
	d, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if st, err := os.Stat(filepath.Join(d, "vm")); err == nil && st.IsDir() {
			return d, nil
		}
		p := filepath.Dir(d)
		if p == d {
			return "", errors.New("not inside the repository (no vm/ above the working directory); use --root")
		}
		d = p
	}
}

func main() {
	if len(os.Args) < 2 || strings.HasPrefix(os.Args[1], "-") {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	fl := flag.NewFlagSet(cmd, flag.ExitOnError)
	fl.Usage = usage
	layers := fl.String("layer", "luks,fs", "layers to test: luks (the block device, no file system), fs (a file system on a volume)")
	fsList := fl.String("fs", "ntfs", "file systems for the fs layer ("+strings.Join(fs.Names(), ", ")+", or all)")
	stacks := fl.String("stack", "luks", "under the file system: luks (WinLUKS), plain (a plain disk, no encryption)")
	only := fl.String("only", "", "run only these tests (IDs, names or instance names, comma-separated)")
	skip := fl.String("skip", "", "leave out these tests")
	keepGoing := fl.Bool("keep-going", false, "go on after a failure")
	verifier := fl.Bool("verifier", false, "run under Driver Verifier (tests that don't reboot), then the low-resources pass")
	noDeploy := fl.Bool("no-deploy", false, "use what is installed in the VM")
	seed := fl.Uint64("seed", 20261202, "seed of the generated data")
	root := fl.String("root", "", "the repository (default: found from the working directory)")
	flag.CommandLine = fl
	_ = fl.Parse(os.Args[2:])

	sel := harness.Selection{Only: splitList(*only), Skip: splitList(*skip)}
	for _, l := range splitList(*layers) {
		switch harness.Layer(l) {
		case harness.LayerLUKS, harness.LayerFS:
			sel.Layers = append(sel.Layers, harness.Layer(l))
		default:
			fatalf("unknown layer %q (luks, fs)", l)
		}
	}
	names := splitList(*fsList)
	if len(names) == 1 && names[0] == "all" {
		names = fs.Names()
	}
	for _, n := range names {
		if n == "none" {
			continue
		}
		f, err := fs.Lookup(n)
		if err != nil {
			fatalf("%v", err)
		}
		sel.FS = append(sel.FS, f)
	}
	for _, s := range splitList(*stacks) {
		switch harness.Stack(s) {
		case harness.StackLUKS, harness.StackPlain:
			sel.Stacks = append(sel.Stacks, harness.Stack(s))
		default:
			fatalf("unknown stack %q (luks, plain)", s)
		}
	}

	switch cmd {
	case "list":
		list(sel, *verifier)
		return
	case "run", "deploy":
	default:
		usage()
		os.Exit(2)
	}

	r := *root
	if r == "" {
		var err error
		if r, err = repoRoot(); err != nil {
			fatalf("%v", err)
		}
	}
	env, err := harness.NewEnv(r, *seed)
	if err != nil {
		fatalf("%v", err)
	}
	if err := env.VM.Start(); err != nil {
		fatalf("starting the VM: %v", err)
	}
	if err := env.VM.DetachAll(); err != nil {
		fatalf("%v", err)
	}
	if cmd == "deploy" || !*noDeploy {
		out, err := env.Deploy()
		if err != nil {
			fatalf("deploy: %v", err)
		}
		report.Logf("%s", strings.TrimSpace(out))
	}
	if cmd == "deploy" {
		return
	}

	t0 := time.Now()
	opts := harness.Options{Selection: sel, KeepGoing: *keepGoing}
	var results []harness.Result
	if *verifier {
		insts, skipped := sel.Expand(false)
		var run []harness.Instance
		for _, i := range insts {
			if i.Test.Reboots {
				skipped = append(skipped, harness.Skipped{Instance: i, Why: "restarts the guest (Driver Verifier's settings would have to survive it)"})
				continue
			}
			run = append(run, i)
		}
		logSkipped(skipped)
		// standard flags + I/O verification + deadlock detection + DMA checks + security checks
		if err := env.Verifier(true, "0x209BB", ""); err != nil {
			fatalf("verifier: %v", err)
		}
		opts.Label = "+verifier"
		results = env.RunInstances(run, opts, nil)
		// randomized low-resources simulation: failures are allowed, crashes aren't
		low, lskipped := sel.Expand(true)
		logSkipped(lskipped)
		if len(low) > 0 {
			if err := env.Verifier(true, "0x209BF", `200 '""' '""' 1`); err != nil {
				fatalf("verifier: %v", err)
			}
			results = env.RunInstances(low, opts, results)
		}
		if err := env.Verifier(false, "", ""); err != nil {
			fatalf("verifier: %v", err)
		}
	} else {
		insts, skipped := sel.Expand(false)
		logSkipped(skipped)
		results = env.RunInstances(insts, opts, nil)
	}
	if harness.Summary(results, t0) > 0 {
		os.Exit(1)
	}
}

func logSkipped(s []harness.Skipped) {
	for _, x := range s {
		report.Logf("skipping %s: %s", x.Instance.Name(), x.Why)
	}
}

func list(sel harness.Selection, verifier bool) {
	insts, skipped := sel.Expand(false)
	low, lskipped := sel.Expand(true)
	if verifier {
		insts = append(insts, low...)
	}
	for _, i := range insts {
		flags := ""
		if i.Test.Reboots {
			flags = " (reboots)"
		}
		if i.Test.LowResources {
			flags = " (verifier low-resources pass)"
		}
		fmt.Printf("%-18s %-5s %s%s\n", i.Name(), i.Test.Layer, i.Test.Title, flags)
	}
	for _, x := range append(skipped, lskipped...) {
		if x.Instance.Test.LowResources && !verifier {
			continue
		}
		fmt.Printf("%-18s skip  %s\n", x.Instance.Name(), x.Why)
	}
	if !verifier && len(low) > 0 {
		fmt.Printf("(+%d low-resources instance(s) with --verifier)\n", len(low))
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "wltest: "+format+"\n", args...)
	os.Exit(2)
}
