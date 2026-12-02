// Command reqtrace prints which automated tests name which requirement IDs
// (NFR-QA-01), in Go and TypeScript tests. With -spec it also lists the requirement IDs found in the
// specification that no test names yet, and with -strict it exits non-zero
// when there are any.
//
//	go run ./internal/platform/reqtrace/cmd/reqtrace [-root .] [-spec docs/spec/zeroray-specification.md] [-json] [-strict]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/zerorayhq/zeroray/internal/platform/reqtrace"
)

func main() {
	root := flag.String("root", ".", "repository root to scan")
	spec := flag.String("spec", "", "specification file whose requirement IDs must be covered")
	asJSON := flag.Bool("json", false, "print JSON instead of text")
	strict := flag.Bool("strict", false, "exit 1 when a requirement from -spec has no test")
	withTS := flag.Bool("ts", true, "also scan TypeScript tests (*.test.ts, *.spec.ts)")
	flag.Parse()

	r, err := reqtrace.Scan(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "reqtrace:", err)
		os.Exit(2)
	}
	if *withTS {
		ts, err := reqtrace.ScanTypeScript(*root)
		if err != nil {
			fmt.Fprintln(os.Stderr, "reqtrace:", err)
			os.Exit(2)
		}
		r.Merge(ts)
	}
	var missing []string
	if *spec != "" {
		b, err := os.ReadFile(*spec)
		if err != nil {
			fmt.Fprintln(os.Stderr, "reqtrace:", err)
			os.Exit(2)
		}
		missing = r.Missing(reqtrace.IDsIn(string(b)))
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"covered": r, "missing": missing}); err != nil {
			fmt.Fprintln(os.Stderr, "reqtrace:", err)
			os.Exit(2)
		}
	} else {
		ids := make([]string, 0, len(r))
		for id := range r {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			fmt.Println(id)
			for _, tc := range r[id] {
				fmt.Printf("  %s:%d %s\n", tc.File, tc.Line, tc.Name)
			}
		}
		if *spec != "" {
			fmt.Printf("\n%d requirement IDs covered, %d without a test\n", len(ids), len(missing))
			for _, id := range missing {
				fmt.Println("  missing:", id)
			}
		}
	}
	if *strict && len(missing) > 0 {
		os.Exit(1)
	}
}
