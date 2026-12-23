// Command zeroray-tools carries the few operations that the chart, the
// backup and restore scripts and the CI checks used to run with a shell and
// the Debian tools of the control plane image. The control plane image is
// distroless since ADR-0086 (threat model F2): it has no shell, no tar and no
// softhsm2-util, so these operations are subcommands of one small static
// program next to the control plane binary.
//
//	zeroray-tools token-init -module M -label L -pin-file F -so-pin-file F
//	zeroray-tools wait-tcp [-timeout 5m] HOST:PORT
//	zeroray-tools archive [-z] [-exclude PATH]... DIR   > archive
//	zeroray-tools extract [-z] DIR                      < archive
//	zeroray-tools http-get [-timeout 10s] http://HOST[:PORT]/PATH
//	zeroray-tools tcp-probe [-timeout 5s] [-delay 0s] [-require-blocked] HOST:PORT...
//	zeroray-tools cat FILE...
//	zeroray-tools sleep SECONDS
//
// None of them is a general interpreter: each takes fixed arguments, so an
// exec into the container gains nothing that the control plane binary itself
// does not already offer.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// errUsage marks a command line error; main exits with status 2 for it.
var errUsage = errors.New("usage")

type command struct {
	usage string
	run   func(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error
}

var commands = map[string]command{
	"token-init": {"token-init -module PATH -label LABEL -pin-file FILE -so-pin-file FILE", runTokenInit},
	"wait-tcp":   {"wait-tcp [-timeout DURATION] HOST:PORT", runWaitTCP},
	"archive":    {"archive [-z] [-exclude PATH]... DIR", runArchive},
	"extract":    {"extract [-z] DIR", runExtract},
	"http-get":   {"http-get [-timeout DURATION] http://HOST[:PORT]/PATH", runHTTPGet},
	"tcp-probe":  {"tcp-probe [-timeout DURATION] [-delay DURATION] [-require-blocked] HOST:PORT...", runTCPProbe},
	"cat":        {"cat FILE...", runCat},
	"sleep":      {"sleep SECONDS", runSleep},
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	c, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "zeroray-tools: unknown command %q\n", args[0])
		usage(stderr)
		return 2
	}
	if err := c.run(ctx, args[1:], stdin, stdout, stderr); err != nil {
		if errors.Is(err, errUsage) {
			_, _ = fmt.Fprintf(stderr, "usage: zeroray-tools %s\n", c.usage)
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "zeroray-tools %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: zeroray-tools <command> [arguments]")
	for _, name := range []string{"token-init", "wait-tcp", "archive", "extract", "http-get", "tcp-probe", "cat", "sleep"} {
		_, _ = fmt.Fprintf(w, "  %s\n", commands[name].usage)
	}
}

// newFlags returns a flag set that reports errors as errUsage instead of
// exiting.
func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	return nil
}
