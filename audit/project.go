package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SourceFile represents a single C/C++ source or header file discovered in a project.
type SourceFile struct {
	Path    string
	RelPath string
	Size    int64
	SPDXLic LicenseKind
	SPDXRaw string
}

// ExcludedFile records a source file skipped by an exception rule.
type ExcludedFile struct {
	RelPath string
	Rule    string
}

// Project holds metadata, active source files, and exception records for one codebase.
type Project struct {
	Name     string
	Root     string
	LicStr   string
	Lic      LicenseKind
	IsTarget bool
	Files    []SourceFile
	Excluded []ExcludedFile
	ByPath   map[string]*SourceFile
}

func isCSourceExt(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".c", ".h", ".cpp", ".hpp", ".cc":
		return true
	default:
		return false
	}
}

// LoadProject scans cfg.Path (using the given path directly, without fallback) for C/C++
// source files, applying any configured exception rules.
func LoadProject(cfg ProjectConfig, exceptions []ExceptionRule) (*Project, error) {
	root := filepath.Clean(cfg.Path)
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("cannot access %s (%s): %w", cfg.Name, root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s path is not a directory: %s", cfg.Name, root)
	}

	p := &Project{
		Name:     cfg.Name,
		Root:     root,
		LicStr:   cfg.License,
		Lic:      ParseLicense(cfg.License),
		IsTarget: cfg.IsTarget,
		ByPath:   make(map[string]*SourceFile),
	}

	err = filepath.WalkDir(root, func(fpath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !isCSourceExt(d.Name()) {
			return nil
		}
		fileInfo, err := d.Info()
		if err != nil {
			return nil
		}

		rel, err := filepath.Rel(root, fpath)
		if err != nil {
			rel = fpath
		}
		relSlash := filepath.ToSlash(rel)

		if rule, excluded := MatchException(relSlash, exceptions); excluded {
			p.Excluded = append(p.Excluded, ExcludedFile{
				RelPath: relSlash,
				Rule:    rule.Name,
			})
			return nil
		}

		lic, raw := ScanFileLicense(fpath)
		p.Files = append(p.Files, SourceFile{
			Path:    fpath,
			RelPath: relSlash,
			Size:    fileInfo.Size(),
			SPDXLic: lic,
			SPDXRaw: raw,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(p.Files, func(i, j int) bool {
		return p.Files[i].Path < p.Files[j].Path
	})
	sort.Slice(p.Excluded, func(i, j int) bool {
		return p.Excluded[i].RelPath < p.Excluded[j].RelPath
	})
	for i := range p.Files {
		p.ByPath[p.Files[i].Path] = &p.Files[i]
	}
	return p, nil
}
