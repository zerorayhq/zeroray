// Command operator is the ZeroRay Kubernetes operator (ADR-0085,
// FR-ADM-08). It reconciles the custom resources Application, AccessPolicy,
// ClusterAccessPolicy and RayGroup (zeroray.io/v1alpha1) through Admin API
// v1 with two API tokens, and imports no server package: it talks to
// ZeroRay only over the Admin API (specification section 9).
//
// Configuration comes from the YAML file named by -config or
// ZERORAY_CONFIG and from ZERORAY_* environment variables (ADR-0006); see
// internal/operator.Config and cmd/operator/README.md. The Kubernetes
// connection is the in-cluster configuration, or KUBECONFIG outside a
// cluster. /healthz, /readyz and /metrics are served on the observability
// listener like every component; `operator healthcheck` probes it.
//
// The operator builds with CGO_ENABLED=0.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/zerorayhq/zeroray/internal/operator"
	"github.com/zerorayhq/zeroray/internal/platform/app"
	"github.com/zerorayhq/zeroray/internal/platform/config"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// Set with -ldflags "-X main.version=... -X main.revision=...".
var (
	version  = "dev"
	revision = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.LookupEnv, os.Stdout, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer, onReady func(map[string]net.Addr)) error {
	args, healthcheck := app.SplitHealthcheck(args)
	path, err := app.ConfigPath(operator.Component, args, lookupEnv)
	if err != nil {
		return err
	}
	cfg := operator.Defaults()
	if healthcheck {
		// The probe needs only the observability settings.
		cfg.Operator.Instance, cfg.Operator.Namespace = "probe", "probe"
		cfg.Operator.AdminAPI.URL = "https://unused.invalid"
		cfg.Operator.Tokens.SystemAdministrator.Secret = "unused"
	}
	if err := config.Load(path, config.EnvPrefix, lookupEnv, cfg); err != nil {
		return err
	}
	if healthcheck {
		return app.Probe(ctx, cfg.Observability)
	}
	a, err := app.New(operator.Component, cfg.Common, telemetry.BuildInfo{Version: version, Revision: revision}, stdout)
	if err != nil {
		return err
	}
	restCfg, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("operator: Kubernetes connection: %w", err)
	}
	restCfg.UserAgent = "zeroray-operator/" + version
	m := operator.NewMetrics(a.Metrics)
	mgr, tokens, err := operator.NewManager(ctx, operator.Options{
		Settings: cfg.Operator, RestConfig: restCfg, Logger: a.Logger, Metrics: m,
	})
	if err != nil {
		return err
	}
	tokens.Refresh(ctx)
	a.Health.Register("cache", operator.CacheSynced(mgr))

	appCtx, cancelApp := context.WithCancel(context.WithoutCancel(ctx))
	defer cancelApp()
	appErr := make(chan error, 1)
	go func() { appErr <- a.Run(appCtx, nil, 0, onReady) }()

	err = mgr.Start(ctx)
	if err != nil {
		a.Logger.Error("operator stopped", "error", err)
	}
	a.Health.SetDraining()
	cancelApp()
	if aerr := <-appErr; err == nil {
		err = aerr
	}
	return err
}
