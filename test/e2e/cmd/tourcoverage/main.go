// Command tourcoverage is the tour-coverage guard of the feature tour
// (ADR-0061): it validates the catalogue and checks that every V1
// requirement, Admin API operation, admin page and portal route is covered
// by a catalogue feature. It exits 1 when a check fails.
//
//	go run ./test/e2e/cmd/tourcoverage [-root .]
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/zerorayhq/zeroray/test/e2e/tour/coverage"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tourcoverage", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "repository root")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r, err := coverage.Check(*root, time.Now().UTC())
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "tourcoverage:", err)
		return 2
	}
	counts := map[string]int{}
	for _, f := range r.Features {
		counts[f.Status]++
	}
	_, _ = fmt.Fprintf(stdout, "tour catalogue: %d features (%d active, %d planned, %d quarantined); %d V1 requirements excluded with a reason\n",
		len(r.Features), counts["active"], counts["planned"], counts["quarantined"], len(r.Excluded))
	if len(r.Problems) == 0 {
		_, _ = fmt.Fprintln(stdout, "tour-coverage: ok")
		return 0
	}
	for _, p := range r.Problems {
		_, _ = fmt.Fprintln(stdout, "tour-coverage:", p)
	}
	_, _ = fmt.Fprintf(stdout, "tour-coverage: %d problems (test/e2e/tour/README.md, \"Adding a scenario\")\n", len(r.Problems))
	return 1
}
