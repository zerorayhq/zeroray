// Command tracereport writes the requirement traceability report of
// NFR-QA-01 and gate M1 (issue #39). It lists every requirement of the gate
// with the tests that name it and their outcomes, and exits 1 when a
// requirement has no passing test.
//
//	go test -json ./... > bin/e2e/go-test.json
//	go run ./test/e2e/cmd/tracereport -gate M -go-json bin/e2e/go-test.json \
//	    [-playwright test/e2e/browser/results.json] [-out bin/e2e/traceability-M.md]
//
// See test/e2e/README.md for the evidence rules.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zerorayhq/zeroray/internal/platform/reqtrace"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
	"github.com/zerorayhq/zeroray/test/e2e/traceability"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "tracereport:", err)
		if errors.Is(err, errMissing) {
			os.Exit(1)
		}
		os.Exit(2)
	}
}

var errMissing = errors.New("requirements without a passing test")

func run(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("tracereport", flag.ContinueOnError)
	root := fs.String("root", ".", "repository root")
	spec := fs.String("spec", "docs/spec/zeroray-specification.md", "specification, relative to -root")
	gate := fs.String("gate", "M", "requirement set: M or V1")
	out := fs.String("out", "", "write the Markdown report here instead of stdout")
	allowSim := fs.Bool("allow-simulated", false, "count end-to-end runs against the simulated system")
	allowContract := fs.Bool("allow-contract", false, "count contract self-tests (api/, internal/contracts/)")
	projects := fs.String("browser-projects", strings.Join(traceability.DefaultBrowserProjects, ","), "Playwright projects a browser test must pass in")
	var goJSON, pw multi
	fs.Var(&goJSON, "go-json", "`go test -json` output (repeatable)")
	fs.Var(&pw, "playwright", "Playwright JSON report (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *gate != "M" && *gate != "V1" {
		return fmt.Errorf("-gate must be M or V1")
	}
	if len(goJSON) == 0 {
		return fmt.Errorf("at least one -go-json file is needed: without results no test counts as passing")
	}

	specText, err := os.ReadFile(filepath.Join(*root, *spec))
	if err != nil {
		return err
	}
	module, err := modulePath(filepath.Join(*root, "go.mod"))
	if err != nil {
		return err
	}
	scan, err := reqtrace.Scan(*root)
	if err != nil {
		return err
	}
	results := map[string]traceability.GoResult{}
	for _, f := range goJSON {
		r, err := parseFile(f, func(rd io.Reader) (map[string]traceability.GoResult, error) {
			return traceability.ParseGoTestJSON(rd, harness.TargetMarker)
		})
		if err != nil {
			return err
		}
		traceability.Merge(results, r)
	}
	var browser []traceability.BrowserTest
	for _, f := range pw {
		b, err := parseFile(f, traceability.ParsePlaywright)
		if err != nil {
			return err
		}
		browser = append(browser, b...)
	}

	opts := traceability.Options{Gate: *gate, ModulePath: module, AllowSimulated: *allowSim, AllowContract: *allowContract,
		BrowserProjects: strings.Split(*projects, ",")}
	rows := traceability.Build(traceability.ParseRequirements(string(specText)), scan, results, browser, opts)
	w := stdout
	if *out != "" {
		f, err := os.Create(*out) //nolint:gosec // operator-supplied path
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	if err := traceability.WriteMarkdown(w, rows, opts); err != nil {
		return err
	}
	if missing := traceability.Missing(rows); len(missing) > 0 {
		return fmt.Errorf("%w: %s", errMissing, strings.Join(missing, ", "))
	}
	return nil
}

func parseFile[T any](name string, parse func(io.Reader) (T, error)) (T, error) {
	f, err := os.Open(name) //nolint:gosec // operator-supplied path
	if err != nil {
		var zero T
		return zero, err
	}
	defer func() { _ = f.Close() }()
	return parse(f)
}

func modulePath(gomod string) (string, error) {
	f, err := os.Open(gomod) //nolint:gosec // repository file
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if m, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "module "); ok {
			return strings.TrimSpace(m), nil
		}
	}
	return "", fmt.Errorf("%s has no module line", gomod)
}
