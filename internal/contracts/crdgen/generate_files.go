package crdgen

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Inputs relative to the repository root.
const (
	AdminAPIFile = "api/openapi/admin.yaml"
	CoverageFile = "api/crd/coverage.yaml"
)

// Load reads the inputs below the repository root and generates the outputs.
func Load(root string) (*Config, *Document, *Result, error) {
	cfgData, err := os.ReadFile(filepath.Join(root, CoverageFile)) //nolint:gosec // repository root given by go:generate
	if err != nil {
		return nil, nil, nil, err
	}
	cfg, err := ParseConfig(cfgData)
	if err != nil {
		return nil, nil, nil, err
	}
	docData, err := os.ReadFile(filepath.Join(root, AdminAPIFile)) //nolint:gosec // repository root given by go:generate
	if err != nil {
		return nil, nil, nil, err
	}
	doc, err := ParseDocument(docData)
	if err != nil {
		return nil, nil, nil, err
	}
	res, err := Generate(cfg, doc)
	if err != nil {
		return nil, nil, nil, err
	}
	return cfg, doc, res, nil
}

// Write writes the generated files below root and removes generated files
// that the configuration no longer produces.
func (r *Result) Write(root string, group string) error {
	stale, err := filepath.Glob(filepath.Join(root, CRDDir, group+"_*.yaml"))
	if err != nil {
		return err
	}
	goStale, err := filepath.Glob(filepath.Join(root, GoDir, "*.gen.go"))
	if err != nil {
		return err
	}
	stale = append(stale, goStale...)
	for _, path := range stale {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if _, ok := r.Files[filepath.ToSlash(rel)]; !ok {
			if err := os.Remove(path); err != nil {
				return err
			}
		}
	}
	names := make([]string, 0, len(r.Files))
	for name := range r.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(path, r.Files[name], 0o600); err != nil {
			return fmt.Errorf("write %s: %w", strings.TrimPrefix(name, root), err)
		}
	}
	return nil
}
