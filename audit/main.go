package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type cliConfig struct {
	opt      Options
	targets  []ProjectConfig
	refs     []ProjectConfig
	showHelp bool
}

func findDefaultSimC(argv0 string) string {
	exeDir := filepath.Dir(argv0)
	candidates := []string{
		filepath.Join(exeDir, "bin", "sim_c"),
		filepath.Join(exeDir, "sim_c"),
		"./bin/sim_c",
		"./sim_c",
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() && (info.Mode()&0111) != 0 {
			return c
		}
	}
	return "sim_c"
}

func parseProjectArg(arg string, isTarget bool) (ProjectConfig, bool) {
	name, rest, ok1 := strings.Cut(arg, ":")
	if !ok1 || name == "" {
		return ProjectConfig{}, false
	}
	lic, path, ok2 := strings.Cut(rest, ":")
	if !ok2 || lic == "" || path == "" {
		return ProjectConfig{}, false
	}
	return ProjectConfig{
		Name:     name,
		License:  lic,
		Path:     path,
		IsTarget: isTarget,
	}, true
}

func parseCLI(argv0 string, args []string) (cliConfig, error) {
	cfg := cliConfig{
		opt: Options{
			SimCPath:    findDefaultSimC(argv0),
			MinTokens:   DefaultMinTokens,
			Exhaustive:  true,
			IncludeData: true,
		},
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			cfg.showHelp = true
			return cfg, nil
		case a == "--raw":
			cfg.opt.ShowRaw = true
		case a == "--no-data":
			cfg.opt.IncludeData = false
		case a == "--require-calls":
			cfg.opt.RequireCalls = true
		case a == "--no-exhaustive":
			cfg.opt.Exhaustive = false
		case a == "--show-code":
			cfg.opt.ShowCode = true
		case a == "--percent":
			cfg.opt.ShowPercent = true
		case a == "--no-exceptions":
			cfg.opt.NoExceptions = true
		case a == "--min-tokens" && i+1 < len(args):
			i++
			v, err := strconv.Atoi(args[i])
			if err != nil || v < MinAllowedTokens {
				v = MinAllowedTokens
			}
			cfg.opt.MinTokens = v
		case a == "--sim" && i+1 < len(args):
			i++
			cfg.opt.SimCPath = args[i]
		case a == "--target" && i+1 < len(args):
			i++
			pc, ok := parseProjectArg(args[i], true)
			if !ok {
				return cfg, errors.New("invalid --target specification (expected NAME:LIC:PATH)")
			}
			cfg.targets = append(cfg.targets, pc)
		case a == "--ref" && i+1 < len(args):
			i++
			pc, ok := parseProjectArg(args[i], false)
			if !ok {
				return cfg, errors.New("invalid --ref specification (expected NAME:LIC:PATH)")
			}
			cfg.refs = append(cfg.refs, pc)
		default:
			return cfg, fmt.Errorf("unknown option: %s", a)
		}
	}
	return cfg, nil
}

func loadProjectsFromCLI(cfg cliConfig, exceptions []ExceptionRule) (targets, refs []*Project, err error) {
	if len(cfg.targets) == 0 && len(cfg.refs) == 0 {
		return loadDefaultProjects(exceptions)
	}

	for _, tc := range cfg.targets {
		p, err := LoadProject(tc, exceptions)
		if err != nil {
			return nil, nil, err
		}
		targets = append(targets, p)
	}
	for _, rc := range cfg.refs {
		p, err := LoadProject(rc, exceptions)
		if err != nil {
			return nil, nil, err
		}
		refs = append(refs, p)
	}
	return targets, refs, nil
}

func loadDefaultProjects(exceptions []ExceptionRule) (targets, refs []*Project, err error) {
	for _, spec := range DefaultProjects {
		p, err := LoadProject(spec, exceptions)
		if err != nil {
			if spec.Optional && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, err
		}
		if spec.IsTarget {
			targets = append(targets, p)
		}
		// Every configured project is also available as a reference so targets
		// are cross-checked against each other in stronger -> weaker directions.
		refs = append(refs, p)
	}
	return targets, refs, nil
}

func usage(prog string) {
	fmt.Printf(`Usage: %s [options]

Checks target C/C++ projects against reference projects using sim_c
and reports copied/ported code for stronger/incompatible -> weaker/incompatible
license flows (at both project level and per-file SPDX header level).

Defaults (configured in config.go, with no --target / --ref flags):
  Targets:         WinLUKS (LGPL-2.1-or-later), WinExt4 (GPL-2.0-only)
  References:      WinLUKS, WinExt4, WinBtrfs (LGPL-3.0-or-later)
  Exceptions:      argon2, sha256; provenance pair WinLUKS <- WinExt4

Options:
  --target NAME:LIC:PATH   Add a target project to audit
  --ref NAME:LIC:PATH      Add a reference project to check against
  --min-tokens N           sim_c minimum run length -r (default: %d)
  --no-data                Hide constant/data-table matches
  --no-exceptions          Disable default path & provenance pair exclusions
  --require-calls          Pass -F to sim_c (call names must match)
  --no-exhaustive          Omit sim_c -e (faster, may miss secondary refs)
  --raw                    Include unfiltered sim_c noise & compatible matches
  --show-code              Print code excerpts for every reported match
  --percent                Also print sim_c -p file percentage summary
  --sim PATH               Path to sim_c binary
  -h, --help               Show this help
`, prog, DefaultMinTokens)
}

func main() {
	cli, err := parseCLI(os.Args[0], os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		usage(os.Args[0])
		os.Exit(2)
	}
	if cli.showHelp {
		usage(os.Args[0])
		return
	}

	var exceptions []ExceptionRule
	var pairExceptions []PairException
	if !cli.opt.NoExceptions {
		exceptions = DefaultExceptions
		pairExceptions = DefaultPairExceptions
	}

	targets, refs, err := loadProjectsFromCLI(cli, exceptions)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading projects: %v\n", err)
		os.Exit(1)
	}

	PrintHeader(cli.opt, targets, refs, exceptions, pairExceptions)

	pairs, skipped := BuildAuditPairs(targets, refs, pairExceptions)
	reports, err := RunAudit(cli.opt, pairs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	PrintPercentSummaries(reports)
	totalConflicts := PrintPairwiseSummary(reports, skipped)
	PrintDetailedFindings(cli.opt, reports)
	PrintFooter(reports, skipped, totalConflicts)
}
