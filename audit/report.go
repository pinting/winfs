package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// PrintHeader prints engine settings, loaded projects, and active exception rules.
func PrintHeader(opt Options, targets, refs []*Project, exceptions []ExceptionRule, pairExceptions []PairException) {
	fmt.Println("========================================================================")
	fmt.Println("sim_c License & Copied-Code Audit")
	fmt.Printf("Engine: %s (min-tokens=%d, exhaustive=%s, call-match=%s)\n",
		opt.SimCPath, opt.MinTokens, yesNo(opt.Exhaustive), yesNo(opt.RequireCalls))
	if len(exceptions) > 0 {
		names := make([]string, len(exceptions))
		for i, e := range exceptions {
			names[i] = e.Name
		}
		fmt.Printf("Exceptions: %s\n", strings.Join(names, ", "))
	} else {
		fmt.Println("Exceptions: none")
	}
	if len(pairExceptions) > 0 {
		pairs := make([]string, len(pairExceptions))
		for i, pe := range pairExceptions {
			pairs[i] = pe.Target + " <- " + pe.Ref
		}
		fmt.Printf("Pair exceptions: %s\n", strings.Join(pairs, ", "))
	}
	fmt.Println("License filter: stronger/incompatible -> weaker/incompatible (project & per-file SPDX)")
	fmt.Println("========================================================================")

	fmt.Println("Targets:")
	for _, t := range targets {
		printProjectLine(t)
	}
	fmt.Println("References:")
	for _, r := range refs {
		printProjectLine(r)
	}
}

func printProjectLine(p *Project) {
	if len(p.Excluded) > 0 {
		fmt.Printf("  - %-10s [%-17s] %3d files (%d excluded)  (%s)\n",
			p.Name, p.LicStr, len(p.Files), len(p.Excluded), p.Root)
		return
	}
	fmt.Printf("  - %-10s [%-17s] %3d files  (%s)\n", p.Name, p.LicStr, len(p.Files), p.Root)
}

// PrintPercentSummaries outputs optional sim_c -p summaries when --percent is enabled.
func PrintPercentSummaries(reports []PairReport) {
	for _, rep := range reports {
		if rep.PercentOut != "" {
			fmt.Print(rep.PercentOut)
		}
	}
}

// PrintPairwiseSummary prints per-pair match counts, skipped compatible pairs, and returns
// the total number of conflict findings across all checked pairs.
func PrintPairwiseSummary(reports []PairReport, skipped []SkippedPair) int {
	fmt.Println("\n==================== Pairwise Summary ====================")
	totalConflicts := 0

	for _, rep := range reports {
		conflicts, upgrades, codeCnt, dataCnt := countReportStats(rep.Matches)
		totalConflicts += conflicts

		t, r := rep.Pair.Target, rep.Pair.Ref
		projNote := rep.Pair.ProjCompat.String()
		if rep.Pair.FileLevelOnly {
			projNote += " (file-level SPDX audit)"
		}
		fmt.Printf("  %-8s (%s) <- %-10s (%s): %d matches (%d code, %d data) | proj-pair=%s",
			t.Name, t.LicStr, r.Name, r.LicStr, len(rep.Matches), codeCnt, dataCnt, projNote)
		if conflicts > 0 {
			fmt.Printf(" [FILE-CONFLICTS: %d]", conflicts)
		}
		if upgrades > 0 {
			fmt.Printf(" [UPGRADES: %d]", upgrades)
		}
		fmt.Println()
	}

	for _, s := range skipped {
		if s.Reason != "" {
			fmt.Printf("  %-8s (%s) <- %-10s (%s): skipped (%s)\n",
				s.Target.Name, s.Target.LicStr, s.Ref.Name, s.Ref.LicStr, s.Reason)
			continue
		}
		fmt.Printf("  %-8s (%s) <- %-10s (%s): skipped (weaker/compatible license: %s)\n",
			s.Target.Name, s.Target.LicStr, s.Ref.Name, s.Ref.LicStr, s.ProjCompat)
	}
	return totalConflicts
}

func countReportStats(matches []Match) (conflicts, upgrades, codeCnt, dataCnt int) {
	for _, m := range matches {
		if m.Stats.Verdict == VCopyData {
			dataCnt++
		} else if m.Stats.Verdict != VRejectData && m.Stats.Verdict != VRejectBoilerplate {
			codeCnt++
		}
		switch m.Compat {
		case CompatConflict:
			conflicts++
		case CompatUpgrade:
			upgrades++
		}
	}
	return conflicts, upgrades, codeCnt, dataCnt
}

// PrintDetailedFindings prints each verified match grouped by project pair.
func PrintDetailedFindings(opt Options, reports []PairReport) {
	fmt.Println("\n==================== Detailed Findings ====================")
	totalMatches := 0
	for _, rep := range reports {
		totalMatches += len(rep.Matches)
	}
	if totalMatches == 0 {
		fmt.Println("  No copied code matches found above threshold.")
		return
	}

	for _, rep := range reports {
		if len(rep.Matches) == 0 {
			continue
		}
		tgt, ref := rep.Pair.Target, rep.Pair.Ref
		fmt.Printf("\n[Target: %s <- Source: %s]\n", tgt.Name, ref.Name)
		for _, m := range rep.Matches {
			printMatchDetail(opt, tgt, ref, m)
		}
	}
}

func printMatchDetail(opt Options, tgt, ref *Project, m Match) {
	tRel, tSPDX := resolveFileDisplay(tgt, m.TPath)
	rRel, rSPDX := resolveFileDisplay(ref, m.RPath)

	litStr := "n/a"
	if m.Stats.LitPct >= 0 {
		litStr = fmt.Sprintf("%d%%", m.Stats.LitPct)
	}

	fmt.Printf("  * %-15s | %s\n", m.Stats.Verdict, m.Compat)
	fmt.Printf("    Target:      %s:%s:%d-%d  [Eff: %s, Header: %s]\n",
		tgt.Name, tRel, m.T1, m.T2, m.EffTargetLic, tSPDX)
	fmt.Printf("    Copied from: %s:%s:%d-%d  [Eff: %s, Header: %s]\n",
		ref.Name, rRel, m.R1, m.R2, m.EffRefLic, rSPDX)
	fmt.Printf("    Metrics:     sim_tokens=%d  exact=%d%%  content=%d%%  lit=%s  id_exact=%d%%  id_map=%d%%  calls=%d/%d\n",
		m.SimTokens, m.Stats.ExactPct, m.Stats.ContentPct, litStr,
		m.Stats.IDExactPct, m.Stats.IDMapPct, m.Stats.CallExact, m.Stats.CallTotal)

	if opt.ShowCode {
		printCodeExcerpt("Target", m.TPath, m.T1, m.T2, MaxExcerptLines)
		printCodeExcerpt("Source", m.RPath, m.R1, m.R2, MaxExcerptLines)
	}
}

func resolveFileDisplay(proj *Project, path string) (relPath, spdx string) {
	relPath = path
	spdx = proj.LicStr
	if sf := proj.ByPath[path]; sf != nil {
		relPath = sf.RelPath
		if sf.SPDXRaw != "" {
			spdx = sf.SPDXRaw
		}
	}
	return relPath, spdx
}

// PrintFooter prints the final summary line across all audited pairs.
func PrintFooter(reports []PairReport, skipped []SkippedPair, totalConflicts int) {
	totalMatches := 0
	for _, rep := range reports {
		totalMatches += len(rep.Matches)
	}
	fmt.Printf("\nSummary: %d verified findings across %d audited project pairs (%d skipped, %d license conflicts).\n",
		totalMatches, len(reports), len(skipped), totalConflicts)
}

func printCodeExcerpt(label, path string, l1, l2, maxLines int) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	fmt.Printf("    %s (%s:%d-%d):\n", label, path, l1, l2)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), ScannerMaxLineSize)
	shown := 0
	for cur := 1; sc.Scan(); cur++ {
		if cur < l1 {
			continue
		}
		if cur > l2 {
			break
		}
		if shown < maxLines {
			fmt.Printf("      %5d | %s\n", cur, sc.Text())
			shown++
		} else {
			fmt.Printf("      ... (%d more lines)\n", (l2-cur)+1)
			break
		}
	}
}
