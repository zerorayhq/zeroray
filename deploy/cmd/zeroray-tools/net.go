package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
)

// runWaitTCP waits until HOST:PORT accepts a TCP connection: the chart's
// wait-for-database init container (it replaces bash's /dev/tcp loop).
func runWaitTCP(ctx context.Context, args []string, _ io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("wait-tcp", stderr)
	timeout := fs.Duration("timeout", 5*time.Minute, "give up after this long")
	interval := fs.Duration("interval", 2*time.Second, "pause between attempts")
	if err := parse(fs, args); err != nil || fs.NArg() != 1 {
		return errUsage
	}
	addr := fs.Arg(0)
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("%q: %w", addr, err)
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	var d net.Dialer
	var last error
	for {
		attempt, stop := context.WithTimeout(ctx, 2*time.Second)
		c, err := d.DialContext(attempt, "tcp", addr)
		stop()
		if err == nil {
			_ = c.Close()
			_, _ = fmt.Fprintf(stdout, "%s is reachable\n", addr)
			return nil
		}
		last = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s not reachable after %s: %w", addr, *timeout, last)
		case <-time.After(*interval):
		}
	}
}

// runHTTPGet sends one plain HTTP GET from inside the container and prints
// the status line, a blank line and the body; it does not follow redirects.
// The k3d install checks use it to prove that the control plane pod (its
// network policies) reaches Keycloak and MinIO. Only http:// is accepted:
// it is a reachability probe, not a client for secrets.
func runHTTPGet(ctx context.Context, args []string, _ io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("http-get", stderr)
	timeout := fs.Duration("timeout", 10*time.Second, "time limit of the request")
	if err := parse(fs, args); err != nil || fs.NArg() != 1 {
		return errUsage
	}
	u, err := url.Parse(fs.Arg(0))
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return fmt.Errorf("%q is not an http:// URL", fs.Arg(0))
	}
	client := &http.Client{
		Timeout:   *timeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := fmt.Fprintf(stdout, "%s %s\r\n\r\n", resp.Proto, resp.Status); err != nil {
		return err
	}
	_, err = io.Copy(stdout, io.LimitReader(resp.Body, 16<<20))
	return err
}

// runCat writes files to stdout.
func runCat(_ context.Context, args []string, _ io.Reader, stdout, _ io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	for _, name := range args {
		f, err := os.Open(name) // #nosec G304 G703 -- the operator names the file
		if err != nil {
			return err
		}
		_, err = io.Copy(stdout, f)
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// runSleep keeps a short-lived volume pod of the backup and restore scripts
// running until it is deleted (SIGTERM ends it at once).
func runSleep(ctx context.Context, args []string, _ io.Reader, _, _ io.Writer) error {
	if len(args) != 1 {
		return errUsage
	}
	n, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil {
		return errUsage
	}
	select {
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil
		}
		return ctx.Err()
	case <-time.After(time.Duration(n) * time.Second):
		return nil
	}
}

// runTCPProbe tries one TCP connection to each HOST:PORT and prints
// "REACHABLE <t>", "blocked <t>" or "DNS FAILED <host>": the network policy
// checks of the k3d jobs run it in probe pods. -require-blocked exits with
// status 1 when a target connects or does not resolve; without it the
// status is 0 and the caller reads the lines. -delay waits first (K3s adds a
// new pod's policy rules shortly after the pod starts).
func runTCPProbe(ctx context.Context, args []string, _ io.Reader, stdout, stderr io.Writer) error {
	fs := newFlags("tcp-probe", stderr)
	timeout := fs.Duration("timeout", 5*time.Second, "time limit of each connection attempt")
	delay := fs.Duration("delay", 0, "wait this long before the first attempt")
	requireBlocked := fs.Bool("require-blocked", false, "fail when a target connects or does not resolve")
	if err := parse(fs, args); err != nil || fs.NArg() == 0 {
		return errUsage
	}
	for _, t := range fs.Args() {
		if _, _, err := net.SplitHostPort(t); err != nil {
			return fmt.Errorf("%q: %w", t, err)
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(*delay):
	}
	failed := false
	var d net.Dialer
	for _, t := range fs.Args() {
		host, _, _ := net.SplitHostPort(t)
		if net.ParseIP(host) == nil {
			lookup, cancel := context.WithTimeout(ctx, *timeout)
			_, err := net.DefaultResolver.LookupHost(lookup, host)
			cancel()
			if err != nil {
				_, _ = fmt.Fprintf(stdout, "DNS FAILED %s\n", host)
				failed = true
				continue
			}
		}
		attempt, cancel := context.WithTimeout(ctx, *timeout)
		c, err := d.DialContext(attempt, "tcp", t)
		cancel()
		if err == nil {
			_ = c.Close()
			_, _ = fmt.Fprintf(stdout, "REACHABLE %s\n", t)
			failed = true
			continue
		}
		_, _ = fmt.Fprintf(stdout, "blocked %s\n", t)
	}
	if failed && *requireBlocked {
		return errors.New("a target was reachable or did not resolve")
	}
	return nil
}
