package main

import (
	"path"
	"strings"
)

const (
	DefaultMinTokens   = 28
	MinAllowedTokens   = 8
	LargeFileBytes     = 150 * 1024
	MaxVerifyTokens    = 4096
	MaxMappingTokens   = 800
	MaxExcerptLines    = 12
	ScannerMaxLineSize = 4 * 1024 * 1024
)

// ProjectConfig defines a project directory and its project-level SPDX license.
// Paths are relative to the legal/ working directory with no absolute path fallback.
type ProjectConfig struct {
	Name     string
	License  string
	Path     string
	IsTarget bool
	Optional bool
}

// PairException skips a directed (Target <- Ref) audit pair where documented provenance
// establishes that shared code flowed in the opposite (compatible) direction.
type PairException struct {
	Target string
	Ref    string
	Reason string
}

// ExceptionRule excludes well-known vendored or public-domain components from scanning.
type ExceptionRule struct {
	Name        string
	Description string
	Keywords    []string
}

// Matches reports whether a slash-normalized relative file path matches this exception rule.
// A keyword matches if it equals a path segment (e.g. "lib/argon2/...") or appears in the
// base filename (e.g. "common/sha256.c"), case-insensitively.
func (r ExceptionRule) Matches(relPath string) bool {
	norm := strings.ToLower(strings.TrimPrefix(path.Clean(strings.ReplaceAll(relPath, "\\", "/")), "./"))
	segments := strings.Split(norm, "/")
	base := segments[len(segments)-1]

	for _, kw := range r.Keywords {
		needle := strings.ToLower(kw)
		if strings.Contains(base, needle) {
			return true
		}
		for _, seg := range segments {
			if seg == needle {
				return true
			}
		}
	}
	return false
}

// DefaultProjects lists the default scan targets and reference projects using relative paths.
var DefaultProjects = []ProjectConfig{
	{
		Name:     "WinLUKS",
		License:  "LGPL-2.1-or-later",
		Path:     "../luks/src",
		IsTarget: true,
	},
	{
		Name:     "WinExt4",
		License:  "GPL-2.0-only",
		Path:     "../ext4/src",
		IsTarget: true,
	},
	{
		Name:     "WinBtrfs",
		License:  "LGPL-3.0-or-later",
		Path:     "../btrfs/src",
		IsTarget: false,
	},
}

// DefaultPairExceptions lists directed pairs skipped due to established git provenance.
var DefaultPairExceptions = []PairException{
	{
		Target: "WinLUKS",
		Ref:    "WinExt4",
		Reason: "provenance: shared driver plumbing was authored in WinLUKS (LGPL-2.1-or-later) first and copied into WinExt4 (GPL-2.0-or-later)",
	},
}

// DefaultExceptions excludes vendored Argon2 (CC0-1.0 / Apache-2.0) and public-domain SHA-256.
var DefaultExceptions = []ExceptionRule{
	{
		Name:        "argon2",
		Description: "Vendored Argon2 reference implementation (CC0-1.0 / Apache-2.0)",
		Keywords:    []string{"argon2"},
	},
	{
		Name:        "sha256",
		Description: "Public-domain / Unlicense SHA-256 implementation",
		Keywords:    []string{"sha256"},
	},
}

// MatchException returns the first exception rule matching relPath, if any.
func MatchException(relPath string, rules []ExceptionRule) (ExceptionRule, bool) {
	for _, rule := range rules {
		if rule.Matches(relPath) {
			return rule, true
		}
	}
	return ExceptionRule{}, false
}

// MatchPairException returns the first pair exception matching (target, ref), if any.
func MatchPairException(target, ref string, rules []PairException) (PairException, bool) {
	for _, rule := range rules {
		if strings.EqualFold(rule.Target, target) && strings.EqualFold(rule.Ref, ref) {
			return rule, true
		}
	}
	return PairException{}, false
}
