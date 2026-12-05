package main

import (
	"bufio"
	"os"
	"strings"
)

// VerifyVerdict classifies a sim_c candidate match after lexical verification.
type VerifyVerdict int

const (
	VRejectData VerifyVerdict = iota
	VRejectBoilerplate
	VCopyData
	VVerbatim
	VCopiedModified
	VPortedRenamed
)

func (v VerifyVerdict) String() string {
	switch v {
	case VVerbatim:
		return "VERBATIM"
	case VCopiedModified:
		return "COPIED/MODIFIED"
	case VPortedRenamed:
		return "PORTED/RENAMED"
	case VCopyData:
		return "DATA/CONSTANTS"
	case VRejectData:
		return "REJECTED(DATA)"
	default:
		return "REJECTED(BOILERPLATE)"
	}
}

// IsReportable reports whether a verdict should be kept under the given options.
func (v VerifyVerdict) IsReportable(includeData, showRaw bool) bool {
	if showRaw {
		return true
	}
	switch v {
	case VVerbatim, VCopiedModified, VPortedRenamed:
		return true
	case VCopyData:
		return includeData
	default:
		return false
	}
}

// VerifyStats captures token similarity metrics and the final classification verdict.
type VerifyStats struct {
	Verdict    VerifyVerdict
	ExactPct   int
	ContentPct int
	LitPct     int
	IDExactPct int
	IDMapPct   int
	CallExact  int
	CallTotal  int
	TToks      int
	RToks      int
}

type tokenFeatures struct {
	litTotalT, litTotalR int
	contentT, contentR   int
	idTotal, callTotal   int
	ctrlCnt, semiCnt     int
	caseCnt, numCnt      int
	opCommaBrace         int
	defineCnt            int
}

func isLit(t SliceTok) bool {
	return t.Kind == TkNUM || t.Kind == TkSTR
}

func isContent(t SliceTok) bool {
	return t.Kind == TkKW || t.Kind == TkID || t.Kind == TkNUM || t.Kind == TkSTR
}

func isDataPunct(t SliceTok) bool {
	return t.Kind == TkOP && (t.Text == "," || t.Text == "{" || t.Text == "}" || t.Text == "=" || t.Text == "#")
}

func readFileLines(path string, l1, l2 int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	var sb strings.Builder
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), ScannerMaxLineSize)
	for cur := 1; sc.Scan(); cur++ {
		if cur < l1 {
			continue
		}
		if cur > l2 {
			break
		}
		sb.WriteString(sc.Text())
		sb.WriteByte('\n')
	}
	return sb.String(), sc.Err()
}

func extractTokenFeatures(tt, rr []SliceTok) tokenFeatures {
	var f tokenFeatures
	for _, t := range tt {
		if isLit(t) {
			f.litTotalT++
		}
		if isContent(t) {
			f.contentT++
		}
		if t.Kind == TkNUM {
			f.numCnt++
		}
		if t.IsDefine {
			f.defineCnt++
		}
		if t.Kind == TkID {
			f.idTotal++
			if t.IsCall {
				f.callTotal++
			}
		}
		if t.IsCtrl {
			f.ctrlCnt++
		}
		if t.IsSemi {
			f.semiCnt++
		}
		if t.IsCase {
			f.caseCnt++
		}
		if isDataPunct(t) {
			f.opCommaBrace++
		}
	}
	for _, r := range rr {
		if isLit(r) {
			f.litTotalR++
		}
		if isContent(r) {
			f.contentR++
		}
	}
	return f
}

func orderedTokenLCS(a, b []SliceTok, pred func(SliceTok) bool) int {
	sa := filterTokenKeys(a, pred)
	sb := filterTokenKeys(b, pred)
	if len(sa) == 0 || len(sb) == 0 {
		return 0
	}

	const chunkSize = 512
	total := 0
	for ia, ib := 0, 0; ia < len(sa) && ib < len(sb); {
		ca := min(len(sa)-ia, chunkSize)
		cb := min(len(sb)-ib, chunkSize)
		total += lcsLength(sa[ia:ia+ca], sb[ib:ib+cb])
		ia += ca
		ib += cb
	}
	return total
}

func filterTokenKeys(toks []SliceTok, pred func(SliceTok) bool) []string {
	out := make([]string, 0, len(toks))
	for _, t := range toks {
		if pred == nil || pred(t) {
			out = append(out, string(rune(t.Kind))+":"+t.Text)
		}
	}
	return out
}

func lcsLength(a, b []string) int {
	cols := len(b) + 1
	dp := make([]int, 2*cols)
	for i := 1; i <= len(a); i++ {
		cur := dp[(i&1)*cols : (i&1)*cols+cols]
		prev := dp[((i-1)&1)*cols : ((i-1)&1)*cols+cols]
		for j := 1; j <= len(b); j++ {
			if a[i-1] == b[j-1] {
				cur[j] = prev[j-1] + 1
			} else if cur[j-1] > prev[j] {
				cur[j] = cur[j-1]
			} else {
				cur[j] = prev[j]
			}
		}
	}
	return dp[(len(a)&1)*cols+len(b)]
}

// countExactIDMatches performs multiset matching of identifier and function-call names.
func countExactIDMatches(tt, rr []SliceTok) (idExact, distinctIDExact, callExact int) {
	rUsedID := make([]bool, len(rr))
	rUsedCall := make([]bool, len(rr))
	seenExactIDs := make(map[string]bool)

	for _, t := range tt {
		if t.Kind != TkID {
			continue
		}
		for j, r := range rr {
			if !rUsedID[j] && r.Kind == TkID && r.Text == t.Text {
				rUsedID[j] = true
				idExact++
				seenExactIDs[t.Text] = true
				break
			}
		}
		if t.IsCall {
			for j, r := range rr {
				if !rUsedCall[j] && r.Kind == TkID && r.IsCall && r.Text == t.Text {
					rUsedCall[j] = true
					callExact++
					break
				}
			}
		}
	}
	return idExact, len(seenExactIDs), callExact
}

// measureIdentifierBijection aligns normalized token streams via LCS and measures how
// consistently identifiers map 1-to-1 (to distinguish ported/renamed code from coincidence).
func measureIdentifierBijection(tt, rr []SliceTok) (idPairs, idConsistent, distinctPairs int) {
	if len(tt) > MaxMappingTokens || len(rr) > MaxMappingTokens {
		return 0, 0, 0
	}

	cols := len(rr) + 1
	dp := make([]uint16, (len(tt)+1)*cols)
	for i := 1; i <= len(tt); i++ {
		for j := 1; j <= len(rr); j++ {
			if tt[i-1].Norm == rr[j-1].Norm {
				dp[i*cols+j] = dp[(i-1)*cols+(j-1)] + 1
			} else if dp[(i-1)*cols+j] >= dp[i*cols+(j-1)] {
				dp[i*cols+j] = dp[(i-1)*cols+j]
			} else {
				dp[i*cols+j] = dp[i*cols+(j-1)]
			}
		}
	}

	t2r := make(map[string]string)
	r2t := make(map[string]string)
	for i, j := len(tt), len(rr); i > 0 && j > 0; {
		if tt[i-1].Norm == rr[j-1].Norm {
			if tt[i-1].Kind == TkID && rr[j-1].Kind == TkID {
				idPairs++
				th, rh := tt[i-1].Text, rr[j-1].Text
				prevR, hasT := t2r[th]
				prevT, hasR := r2t[rh]
				if hasT && hasR && prevR == rh && prevT == th {
					idConsistent++
				} else if !hasT && !hasR {
					t2r[th] = rh
					r2t[rh] = th
					distinctPairs++
					idConsistent++
				}
			}
			i--
			j--
		} else if dp[(i-1)*cols+j] >= dp[i*cols+(j-1)] {
			i--
		} else {
			j--
		}
	}
	return idPairs, idConsistent, distinctPairs
}

func classifyVerdict(vs VerifyStats, feat tokenFeatures, minLit, litMatch, distinctIDExact, distinctIDPairs, simTokens int) VerifyVerdict {
	isMacroTable := feat.defineCnt >= 3 && feat.ctrlCnt == 0 && feat.semiCnt == 0 && feat.callTotal == 0
	isDataOnly := isMacroTable ||
		(feat.ctrlCnt == 0 && feat.callTotal == 0 && (feat.numCnt+feat.opCommaBrace)*100 >= vs.TToks*60)
	isRepSwitch := feat.caseCnt >= 3 && vs.CallExact == 0 && distinctIDExact <= 2

	if isDataOnly {
		if (minLit >= 4 && vs.LitPct >= 75) || (vs.ContentPct >= 70 && distinctIDExact >= 2) {
			return VCopyData
		}
		return VRejectData
	}
	if isRepSwitch {
		return VRejectBoilerplate
	}
	if feat.callTotal >= 4 && vs.CallExact == 0 && vs.ContentPct < 60 {
		return VRejectBoilerplate
	}

	grounded := distinctIDExact >= 2 || vs.CallExact >= 2 ||
		(minLit >= 2 && litMatch >= 2 && vs.LitPct >= 50)

	switch {
	case vs.ExactPct >= 75 && vs.ContentPct >= 65 && grounded:
		return VVerbatim
	case vs.ExactPct >= 45 && vs.ContentPct >= 45 && grounded:
		return VCopiedModified
	case vs.IDMapPct >= 75 &&
		(vs.CallExact >= 2 ||
			(vs.ContentPct >= 35 && simTokens >= 45 && grounded) ||
			(simTokens >= 60 && distinctIDPairs >= 4 && feat.ctrlCnt >= 3 && (distinctIDExact >= 2 || feat.semiCnt >= 5))):
		return VPortedRenamed
	default:
		return VRejectBoilerplate
	}
}

// VerifyMatch reads the matched target and reference line ranges, computes lexical
// similarity metrics, and classifies whether the overlap is real copying or boilerplate.
func VerifyMatch(tPath string, t1, t2 int, rPath string, r1, r2, simTokens int) VerifyStats {
	var vs VerifyStats
	if (t2-t1+1 < 3 || r2-r1+1 < 3) && simTokens < 48 {
		vs.Verdict = VRejectBoilerplate
		return vs
	}

	tSrc, err1 := readFileLines(tPath, t1, t2)
	rSrc, err2 := readFileLines(rPath, r1, r2)
	if err1 != nil || err2 != nil {
		vs.Verdict = VRejectBoilerplate
		return vs
	}

	tt := TokenizeSlice(tSrc, MaxVerifyTokens)
	rr := TokenizeSlice(rSrc, MaxVerifyTokens)
	vs.TToks = len(tt)
	vs.RToks = len(rr)
	if len(tt) == 0 || len(rr) == 0 {
		vs.Verdict = VRejectBoilerplate
		return vs
	}

	feat := extractTokenFeatures(tt, rr)
	litMatch := orderedTokenLCS(tt, rr, isLit)
	contentMatch := orderedTokenLCS(tt, rr, isContent)
	exactMatched := orderedTokenLCS(tt, rr, nil)
	idExact, distinctIDExact, callExact := countExactIDMatches(tt, rr)
	idPairs, idConsistent, distinctIDPairs := measureIdentifierBijection(tt, rr)

	minN := min(len(tt), len(rr))
	minLit := min(feat.litTotalT, feat.litTotalR)
	minContent := min(feat.contentT, feat.contentR)

	if minN > 0 {
		vs.ExactPct = (exactMatched * 100) / minN
	}
	if minContent > 0 {
		vs.ContentPct = (contentMatch * 100) / minContent
	}
	if minLit > 0 {
		vs.LitPct = (litMatch * 100) / minLit
	} else {
		vs.LitPct = -1
	}
	if feat.idTotal > 0 {
		vs.IDExactPct = (idExact * 100) / feat.idTotal
	}
	if idPairs > 0 {
		vs.IDMapPct = (idConsistent * 100) / idPairs
	} else {
		vs.IDMapPct = 100
	}
	vs.CallExact = callExact
	vs.CallTotal = feat.callTotal

	vs.Verdict = classifyVerdict(vs, feat, minLit, litMatch, distinctIDExact, distinctIDPairs, simTokens)
	return vs
}
