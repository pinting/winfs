package main

// TokKind identifies the lexical category of a C/C++ token.
type TokKind int

const (
	TkKW TokKind = iota + 1
	TkID
	TkNUM
	TkSTR
	TkOP
)

// SliceTok represents a single lexical token extracted from a matched code slice.
type SliceTok struct {
	Kind     TokKind
	Text     string
	Norm     string
	IsCall   bool
	IsCtrl   bool
	IsSemi   bool
	IsCase   bool
	IsDefine bool
}

var cKeywords = map[string]bool{
	"auto": true, "break": true, "case": true, "char": true, "const": true,
	"continue": true, "default": true, "do": true, "double": true, "else": true,
	"enum": true, "extern": true, "float": true, "for": true, "goto": true,
	"if": true, "inline": true, "int": true, "long": true, "register": true,
	"restrict": true, "return": true, "short": true, "signed": true, "sizeof": true,
	"static": true, "struct": true, "switch": true, "typedef": true, "union": true,
	"unsigned": true, "void": true, "volatile": true, "while": true, "_Bool": true,
	"bool": true, "true": true, "false": true, "NULL": true, "nullptr": true,
	"class": true, "template": true, "typename": true,
}

var ctrlKeywords = map[string]bool{
	"if": true, "else": true, "for": true, "while": true,
	"do": true, "switch": true, "case": true, "return": true, "goto": true,
}

var ppDirectives = map[string]bool{
	"define": true, "ifdef": true, "ifndef": true, "if": true,
	"elif": true, "else": true, "endif": true, "undef": true, "pragma": true,
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIIHex(b byte) bool {
	return isASCIIDigit(b) || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\f' || b == '\v'
}

func isIdentStart(b byte) bool {
	return isASCIIAlpha(b) || b == '_'
}

func isIdentPart(b byte) bool {
	return isASCIIAlpha(b) || isASCIIDigit(b) || b == '_'
}

type sliceLexer struct {
	src            string
	pos            int
	inBlockComment bool
}

// TokenizeSlice lexes a C/C++ source excerpt into up to maxToks tokens.
func TokenizeSlice(src string, maxToks int) []SliceTok {
	lx := sliceLexer{src: src}
	out := make([]SliceTok, 0, 128)

	for lx.pos < len(lx.src) && len(out) < maxToks {
		if lx.skipIgnored() {
			continue
		}
		if tok, ok := lx.nextToken(); ok {
			out = append(out, tok)
		}
	}
	return out
}

func (lx *sliceLexer) skipIgnored() bool {
	n := len(lx.src)
	if lx.inBlockComment {
		if lx.pos+1 < n && lx.src[lx.pos] == '*' && lx.src[lx.pos+1] == '/' {
			lx.inBlockComment = false
			lx.pos += 2
		} else {
			lx.pos++
		}
		return true
	}
	if isSpace(lx.src[lx.pos]) {
		lx.pos++
		return true
	}
	if lx.pos+1 < n && lx.src[lx.pos] == '/' && lx.src[lx.pos+1] == '/' {
		lx.skipToEOL()
		return true
	}
	if lx.pos+1 < n && lx.src[lx.pos] == '/' && lx.src[lx.pos+1] == '*' {
		lx.inBlockComment = true
		lx.pos += 2
		return true
	}
	return false
}

func (lx *sliceLexer) skipToEOL() {
	for lx.pos < len(lx.src) && lx.src[lx.pos] != '\n' {
		lx.pos++
	}
}

func (lx *sliceLexer) nextToken() (SliceTok, bool) {
	b := lx.src[lx.pos]
	switch {
	case b == '#':
		if tok, handled := lx.scanPreprocessor(); handled {
			return tok, tok.Kind != 0
		}
		return lx.scanOperator(), true
	case lx.atStringOrChar():
		return lx.scanStringOrChar(), true
	case isASCIIDigit(b):
		return lx.scanNumber(), true
	case isIdentStart(b):
		return lx.scanWord(), true
	default:
		return lx.scanOperator(), true
	}
}

func (lx *sliceLexer) scanPreprocessor() (SliceTok, bool) {
	n := len(lx.src)
	q := lx.pos + 1
	for q < n && (lx.src[q] == ' ' || lx.src[q] == '\t') {
		q++
	}
	kwStart := q
	for q < n && isASCIIAlpha(lx.src[q]) {
		q++
	}
	kw := lx.src[kwStart:q]
	if kw == "include" {
		lx.skipToEOL()
		return SliceTok{}, true
	}
	if ppDirectives[kw] {
		lx.pos = q
		return SliceTok{
			Kind:     TkKW,
			Text:     "#" + kw,
			Norm:     "#" + kw,
			IsDefine: kw == "define",
		}, true
	}
	return SliceTok{}, false
}

func (lx *sliceLexer) atStringOrChar() bool {
	b := lx.src[lx.pos]
	if b == '"' || b == '\'' {
		return true
	}
	if lx.pos+1 < len(lx.src) && (b == 'L' || b == 'u' || b == 'U') {
		next := lx.src[lx.pos+1]
		return next == '"' || next == '\''
	}
	return false
}

func (lx *sliceLexer) scanStringOrChar() SliceTok {
	start := lx.pos
	n := len(lx.src)
	if lx.src[lx.pos] != '"' && lx.src[lx.pos] != '\'' {
		lx.pos++
	}
	quote := lx.src[lx.pos]
	lx.pos++
	for lx.pos < n && lx.src[lx.pos] != quote {
		if lx.src[lx.pos] == '\\' && lx.pos+1 < n {
			lx.pos += 2
		} else {
			lx.pos++
		}
	}
	if lx.pos < n && lx.src[lx.pos] == quote {
		lx.pos++
	}
	return SliceTok{
		Kind: TkSTR,
		Text: lx.src[start:lx.pos],
		Norm: "$STR",
	}
}

func (lx *sliceLexer) scanNumber() SliceTok {
	start := lx.pos
	n := len(lx.src)

	if lx.pos+1 < n && lx.src[lx.pos] == '0' && isRadixPrefix(lx.src[lx.pos+1]) {
		lx.pos += 2
		for lx.pos < n && isASCIIHex(lx.src[lx.pos]) {
			lx.pos++
		}
	} else {
		lx.scanDecimalBody()
	}

	valEnd := lx.pos
	for lx.pos < n && isNumSuffix(lx.src[lx.pos]) {
		lx.pos++
	}
	return SliceTok{
		Kind: TkNUM,
		Text: lx.src[start:valEnd],
		Norm: "$NUM",
	}
}

func (lx *sliceLexer) scanDecimalBody() {
	n := len(lx.src)
	for lx.pos < n {
		c := lx.src[lx.pos]
		if isASCIIDigit(c) || c == '.' {
			lx.pos++
		} else if (c == 'e' || c == 'E') && lx.pos+1 < n &&
			(lx.src[lx.pos+1] == '+' || lx.src[lx.pos+1] == '-' || isASCIIDigit(lx.src[lx.pos+1])) {
			if lx.src[lx.pos+1] == '+' || lx.src[lx.pos+1] == '-' {
				lx.pos += 2
			} else {
				lx.pos++
			}
		} else {
			break
		}
	}
}

func isRadixPrefix(b byte) bool {
	return b == 'x' || b == 'X' || b == 'b' || b == 'B'
}

func isNumSuffix(b byte) bool {
	return b == 'u' || b == 'U' || b == 'l' || b == 'L' || b == 'f' || b == 'F'
}

func (lx *sliceLexer) scanWord() SliceTok {
	start := lx.pos
	n := len(lx.src)
	for lx.pos < n && isIdentPart(lx.src[lx.pos]) {
		lx.pos++
	}
	word := lx.src[start:lx.pos]

	ws := lx.pos
	for ws < n && (lx.src[ws] == ' ' || lx.src[ws] == '\t') {
		ws++
	}

	if cKeywords[word] {
		return SliceTok{
			Kind:   TkKW,
			Text:   word,
			Norm:   "KW:" + word,
			IsCtrl: ctrlKeywords[word],
			IsCase: word == "case",
		}
	}
	return SliceTok{
		Kind:   TkID,
		Text:   word,
		Norm:   "$ID",
		IsCall: ws < n && lx.src[ws] == '(',
	}
}

func (lx *sliceLexer) scanOperator() SliceTok {
	start := lx.pos
	n := len(lx.src)
	if lx.pos+1 < n {
		two := lx.src[lx.pos : lx.pos+2]
		switch two {
		case "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=",
			"&&", "||", "+=", "-=", "*=", "/=", "&=", "|=", "^=", "::":
			lx.pos += 2
			if (two == "<<" || two == ">>") && lx.pos < n && lx.src[lx.pos] == '=' {
				lx.pos++
			}
		default:
			lx.pos++
		}
	} else {
		lx.pos++
	}
	op := lx.src[start:lx.pos]
	return SliceTok{
		Kind:   TkOP,
		Text:   op,
		Norm:   "OP:" + op,
		IsSemi: op == ";",
	}
}
