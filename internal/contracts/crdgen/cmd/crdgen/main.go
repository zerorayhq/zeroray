// Command crdgen writes the CRD manifests of the ZeroRay operator to api/crd/
// and their Go types to api/gen/go/crd/v1alpha1 from api/openapi/admin.yaml
// and api/crd/coverage.yaml (ADR-0085 decision 4). make generate runs it.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/zerorayhq/zeroray/internal/contracts/crdgen"
)

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	cfg, _, res, err := crdgen.Load(*root)
	if err == nil {
		err = res.Write(*root, cfg.Group)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "crdgen:", err)
		os.Exit(1)
	}
}
