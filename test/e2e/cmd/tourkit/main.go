// Command tourkit holds the test services of the feature tour kit for the
// k3d profile (ADR-0061, issue #158). It is a test fixture, never part of a
// ZeroRay deliverable, and runs as non-root in a distroless image built by
// deploy/ci/k3d-install.sh (test/e2e/tour/kit/Dockerfile).
//
//	tourkit echo     -http :8080 -https :8443 -names tour-echo
//	tourkit services -webhook :443 -syslog :6514 -control :8080 -names tour-kit.zeroray-tourkit.svc.cluster.local
//
// echo is an HTTP target next to the kit's ray: it reflects each request
// (method, path, host and headers) as JSON, echoes WebSocket messages, sends
// server-sent events and serves a page that exercises both, on plain HTTP
// and on HTTPS with a certificate of its own CA (FR-ACC-02, FR-ACC-07).
//
// services runs in the cluster where the control plane can reach it: a
// webhook stub (IF-9, api/openapi/webhook.yaml) whose verdict per hook the
// test sets (allow, deny, pending as 202, or a server error) and which keeps
// every call it received, and a syslog sink over TLS (RFC 5425 octet
// counting or LF framing) whose messages the test reads (FR-POL-05,
// FR-AUD-04). Both are controlled through a plain HTTP control API that is
// reached only through a port-forward. See test/e2e/tour/kit/README.md.
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "echo":
		err = runEcho(os.Args[2:])
	case "services":
		err = runServices(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tourkit:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: tourkit echo [-http :8080] [-https :8443] [-names tour-echo]")
	fmt.Fprintln(os.Stderr, "       tourkit services [-webhook :443] [-syslog :6514] [-control :8080] [-names host,...]")
	os.Exit(2)
}
