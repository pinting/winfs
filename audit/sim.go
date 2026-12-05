package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Options controls sim_c execution, filtering, and report verbosity.
type Options struct {
	SimCPath     string
	MinTokens    int
	Exhaustive   bool
	IncludeData  bool
	ShowRaw      bool
	ShowCode     bool
	ShowPercent  bool
	RequireCalls bool
	NoExceptions bool
}

// Match represents one verified code similarity between a target file and a reference file.
type Match struct {
	TPath        string
	RPath        string
	T1, T2       int
	R1, R2       int
	SimTokens    int
	Stats        VerifyStats
	EffTargetLic LicenseKind
	EffRefLic    LicenseKind
	Compat       CompatKind
}

// AuditPair represents a directed (Target <- Ref) project comparison to execute.
type AuditPair struct {
	Target        *Project
	Ref           *Project
	ProjCompat    CompatKind
	FileLevelOnly bool
}

// SkippedPair records a directed project pair skipped because ref -> target is compatible
// (weaker/equal license to stronger license) or excluded by documented provenance.
type SkippedPair struct {
	Target     *Project
	Ref        *Project
	ProjCompat CompatKind
	Reason     string
}

// PairReport holds all findings for one executed AuditPair.
type PairReport struct {
	Pair       AuditPair
	Matches    []Match
	PercentOut string
}

// BuildAuditPairs selects directed (Target <- Ref) pairs where incorporating Ref into
// Target goes from a stronger or incompatible license to a weaker or incompatible one,
// either at the project level or between individual files' SPDX headers.
// Self-pairs are omitted; provenance-exempt and fully compatible pairs are returned in skipped.
func BuildAuditPairs(targets, refs []*Project, pairExceptions []PairException) (pairs []AuditPair, skipped []SkippedPair) {
	for _, tgt := range targets {
		for _, ref := range refs {
			if tgt == ref || (tgt.Name == ref.Name && tgt.Root == ref.Root) {
				continue
			}
			compat := CheckCompat(tgt.Lic, ref.Lic)
			if ex, ok := MatchPairException(tgt.Name, ref.Name, pairExceptions); ok {
				skipped = append(skipped, SkippedPair{
					Target:     tgt,
					Ref:        ref,
					ProjCompat: compat,
					Reason:     ex.Reason,
				})
				continue
			}
			if compat.NeedsAudit() {
				pairs = append(pairs, AuditPair{
					Target:     tgt,
					Ref:        ref,
					ProjCompat: compat,
				})
				continue
			}
			tFiles, rFiles := filterConflictingFiles(tgt, ref)
			if len(tFiles) > 0 && len(rFiles) > 0 {
				pairs = append(pairs, AuditPair{
					Target:        tgt,
					Ref:           ref,
					ProjCompat:    compat,
					FileLevelOnly: true,
				})
				continue
			}
			skipped = append(skipped, SkippedPair{
				Target:     tgt,
				Ref:        ref,
				ProjCompat: compat,
			})
		}
	}
	return pairs, skipped
}

// filterConflictingFiles returns the subsets of target and reference files whose
// effective file-level SPDX licenses require auditing even when project-level licenses
// are compatible (e.g., GPL-2.0-or-later files inside a GPL-2.0-only target checked
// against a GPL-2.0-only reference).
func filterConflictingFiles(tgt, ref *Project) (tgtFiles, refFiles []SourceFile) {
	refLics := make(map[LicenseKind]bool)
	for _, rf := range ref.Files {
		eff := ref.Lic
		if rf.SPDXLic != LicUnknown {
			eff = rf.SPDXLic
		}
		refLics[eff] = true
	}

	tgtLics := make(map[LicenseKind]bool)
	for _, tf := range tgt.Files {
		for rLic := range refLics {
			_, _, c := EffectiveCompat(tgt.Lic, tf.SPDXLic, ref.Lic, rLic)
			if c.NeedsAudit() {
				tgtFiles = append(tgtFiles, tf)
				eff := tgt.Lic
				if tf.SPDXLic != LicUnknown {
					eff = tf.SPDXLic
				}
				tgtLics[eff] = true
				break
			}
		}
	}
	if len(tgtFiles) == 0 {
		return nil, nil
	}

	for _, rf := range ref.Files {
		for tLic := range tgtLics {
			_, _, c := EffectiveCompat(tgt.Lic, tLic, ref.Lic, rf.SPDXLic)
			if c.NeedsAudit() {
				refFiles = append(refFiles, rf)
				break
			}
		}
	}
	return tgtFiles, refFiles
}

// RunAudit executes all audit pairs concurrently and returns their reports in input order.
func RunAudit(opt Options, pairs []AuditPair) ([]PairReport, error) {
	reports := make([]PairReport, len(pairs))
	errs := make([]error, len(pairs))

	var wg sync.WaitGroup
	for i, pair := range pairs {
		wg.Add(1)
		go func(idx int, p AuditPair) {
			defer wg.Done()
			rep, err := scanPair(opt, p)
			reports[idx] = rep
			errs[idx] = err
		}(i, pair)
	}
	wg.Wait()

	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return reports, nil
}

func scanPair(opt Options, pair AuditPair) (PairReport, error) {
	tgt, ref := pair.Target, pair.Ref
	tgtFiles, refFiles := tgt.Files, ref.Files
	if pair.FileLevelOnly && !opt.ShowRaw {
		tgtFiles, refFiles = filterConflictingFiles(tgt, ref)
	}
	var combined []Match

	if opt.Exhaustive {
		smallTgt, largeTgt := splitBySize(tgtFiles, LargeFileBytes)
		smallRef, largeRef := splitBySize(refFiles, LargeFileBytes)

		passes := []struct {
			tgtFiles []SourceFile
			refFiles []SourceFile
			useE     bool
		}{
			{smallTgt, smallRef, true},
			{smallTgt, largeRef, false},
			{largeTgt, refFiles, false},
		}
		for _, p := range passes {
			m, err := runSimCPass(opt, tgt, ref, p.tgtFiles, p.refFiles, p.useE)
			if err != nil {
				return PairReport{}, err
			}
			combined = append(combined, m...)
		}
	} else {
		m, err := runSimCPass(opt, tgt, ref, tgtFiles, refFiles, false)
		if err != nil {
			return PairReport{}, err
		}
		combined = append(combined, m...)
	}

	deduped := dedupMatches(combined)
	sortMatches(deduped)

	rep := PairReport{
		Pair:    pair,
		Matches: deduped,
	}
	if opt.ShowPercent {
		rep.PercentOut = RunSimCPercent(opt, tgt, ref)
	}
	return rep, nil
}

func splitBySize(files []SourceFile, threshold int64) (small, large []SourceFile) {
	for _, f := range files {
		if f.Size >= threshold {
			large = append(large, f)
		} else {
			small = append(small, f)
		}
	}
	return small, large
}

func runSimCPass(opt Options, tgt, ref *Project, tgtFiles, refFiles []SourceFile, useE bool) ([]Match, error) {
	if len(tgtFiles) == 0 || len(refFiles) == 0 {
		return nil, nil
	}

	stdinBuf := buildFileListInput(tgtFiles, refFiles)
	args := buildSimCArgs(opt, useE)

	cmd := exec.Command(opt.SimCPath, args...)
	cmd.Stdin = &stdinBuf
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("sim_c failed (%s <- %s): %w", tgt.Name, ref.Name, err)
	}

	return collectVerifiedMatches(out, opt, tgt, ref)
}

func buildFileListInput(tgtFiles, refFiles []SourceFile) bytes.Buffer {
	var buf bytes.Buffer
	for _, f := range tgtFiles {
		buf.WriteString(f.Path)
		buf.WriteByte('\n')
	}
	buf.WriteString("/\n")
	for _, f := range refFiles {
		buf.WriteString(f.Path)
		buf.WriteByte('\n')
	}
	return buf
}

func buildSimCArgs(opt Options, useE bool) []string {
	args := []string{"-i", "-S", "-n", "-T"}
	if useE {
		args = append(args, "-e")
	}
	if opt.RequireCalls {
		args = append(args, "-F")
	}
	args = append(args, fmt.Sprintf("-r%d", opt.MinTokens))
	return args
}

func collectVerifiedMatches(out []byte, opt Options, tgt, ref *Project) ([]Match, error) {
	var matches []Match
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), ScannerMaxLineSize)

	for sc.Scan() {
		tPath, t1, t2, rPath, r1, r2, toks, ok := parseSimCLine(sc.Text())
		if !ok {
			continue
		}

		vs := VerifyMatch(tPath, t1, t2, rPath, r1, r2, toks)
		if !vs.Verdict.IsReportable(opt.IncludeData, opt.ShowRaw) {
			continue
		}

		var fileTgtLic, fileRefLic LicenseKind
		if tf := tgt.ByPath[tPath]; tf != nil {
			fileTgtLic = tf.SPDXLic
		}
		if rf := ref.ByPath[rPath]; rf != nil {
			fileRefLic = rf.SPDXLic
		}

		effTarget, effRef, compat := EffectiveCompat(tgt.Lic, fileTgtLic, ref.Lic, fileRefLic)
		if !opt.ShowRaw && !compat.NeedsAudit() {
			continue
		}

		matches = append(matches, Match{
			TPath:        tPath,
			RPath:        rPath,
			T1:           t1,
			T2:           t2,
			R1:           r1,
			R2:           r2,
			SimTokens:    toks,
			Stats:        vs,
			EffTargetLic: effTarget,
			EffRefLic:    effRef,
			Compat:       compat,
		})
	}
	return matches, sc.Err()
}

func parseSimCLine(line string) (tPath string, t1, t2 int, rPath string, r1, r2, toks int, ok bool) {
	left, right, found := strings.Cut(line, "|")
	if !found {
		return
	}
	lIdx := strings.LastIndex(left, ": line ")
	rIdx := strings.LastIndex(right, ": line ")
	if lIdx < 0 || rIdx < 0 {
		return
	}
	tPath = left[:lIdx]
	rPath = right[:rIdx]

	var ok1, ok2 bool
	t1, t2, ok1 = parseLineRange(left[lIdx+len(": line "):])
	if !ok1 {
		return
	}

	rRest := right[rIdx+len(": line "):]
	rRange, tokPart, hasBracket := strings.Cut(rRest, "[")
	if !hasBracket {
		return
	}
	r1, r2, ok2 = parseLineRange(rRange)
	if !ok2 {
		return
	}

	tokStr := strings.TrimSuffix(strings.TrimSpace(tokPart), "]")
	var err error
	if toks, err = strconv.Atoi(tokStr); err != nil {
		return
	}
	ok = true
	return
}

func parseLineRange(s string) (a, b int, ok bool) {
	aStr, bStr, found := strings.Cut(s, "-")
	if !found {
		return 0, 0, false
	}
	var err error
	if a, err = strconv.Atoi(strings.TrimSpace(aStr)); err != nil {
		return 0, 0, false
	}
	if b, err = strconv.Atoi(strings.TrimSpace(bStr)); err != nil {
		return 0, 0, false
	}
	return a, b, true
}

// dedupMatches removes matches whose line spans are fully subsumed by a wider match
// between the same pair of files.
func dedupMatches(in []Match) []Match {
	sorted := make([]Match, len(in))
	copy(sorted, in)
	sort.Slice(sorted, func(i, j int) bool {
		spanI := (sorted[i].T2 - sorted[i].T1) + (sorted[i].R2 - sorted[i].R1)
		spanJ := (sorted[j].T2 - sorted[j].T1) + (sorted[j].R2 - sorted[j].R1)
		if spanI != spanJ {
			return spanI > spanJ
		}
		return sorted[i].SimTokens > sorted[j].SimTokens
	})

	out := make([]Match, 0, len(sorted))
	for _, cand := range sorted {
		if isSubsumed(cand, out) {
			continue
		}
		out = append(out, cand)
	}
	return out
}

func isSubsumed(cand Match, existing []Match) bool {
	for _, prev := range existing {
		if prev.TPath == cand.TPath && prev.RPath == cand.RPath &&
			prev.T1 <= cand.T1 && prev.T2 >= cand.T2 &&
			prev.R1 <= cand.R1 && prev.R2 >= cand.R2 {
			return true
		}
	}
	return false
}

func sortMatches(matches []Match) {
	sort.Slice(matches, func(i, j int) bool {
		a, b := matches[i], matches[j]
		if a.Stats.ExactPct != b.Stats.ExactPct {
			return a.Stats.ExactPct > b.Stats.ExactPct
		}
		if a.SimTokens != b.SimTokens {
			return a.SimTokens > b.SimTokens
		}
		if a.TPath != b.TPath {
			return a.TPath < b.TPath
		}
		if a.T1 != b.T1 {
			return a.T1 < b.T1
		}
		if a.RPath != b.RPath {
			return a.RPath < b.RPath
		}
		return a.R1 < b.R1
	})
}

// RunSimCPercent runs sim_c -p for a file-level percentage similarity summary (>=5%).
func RunSimCPercent(opt Options, tgt, ref *Project) string {
	smallTgt, _ := splitBySize(tgt.Files, LargeFileBytes)
	smallRef, _ := splitBySize(ref.Files, LargeFileBytes)
	if len(smallTgt) == 0 || len(smallRef) == 0 {
		return ""
	}

	stdinBuf := buildFileListInput(smallTgt, smallRef)
	cmd := exec.Command(opt.SimCPath, "-i", "-S", "-p", "-T", "-t5", fmt.Sprintf("-r%d", opt.MinTokens))
	cmd.Stdin = &stdinBuf
	out, err := cmd.Output()
	if err != nil {
		return ""
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "\n--- sim_c -p file percentage summary: %s <- %s (>=5%%) ---\n", tgt.Name, ref.Name)
	sc := bufio.NewScanner(bytes.NewReader(out))
	cnt := 0
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, " consists for ") {
			sb.WriteString("  ")
			sb.WriteString(line)
			sb.WriteByte('\n')
			cnt++
		}
	}
	if cnt == 0 {
		sb.WriteString("  (none >= 5%)\n")
	}
	return sb.String()
}
