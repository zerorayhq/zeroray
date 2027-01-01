package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"text/tabwriter"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/configdist"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// The component CA root subcommands of `controlplane pki` (FR-CRT-04,
// ADR-0047 decision 6):
//
//   - ca-status lists the component CA roots with their phase, the
//     fingerprint a data plane pins for the join, sign_from, not_after,
//     retire_after and the valid recorded leaves of a previous root.
//   - rotate-ca -operator <name> -reason <text> [-emergency] starts a
//     rotation. A planned rotation publishes a new root that signs after
//     the publish window; an emergency rotation (compromise) makes the new
//     root sign at once.
//   - retire-ca <id> -operator <name> -reason <text> [-force
//     -confirm-fingerprint <fingerprint>] retires a previous root. Without
//     -force the automatic rules apply (after retire_after, no valid
//     recorded leaf); -force retires at once and needs the root's
//     fingerprint typed as confirmation.
//
// rotate-ca and retire-ca always need the operator and a reason: WS11 writes
// both into the key_rotate audit event, whose actor is the operator. Flags
// may come before or after the root ID. Operators run the subcommands in a
// control plane container, which has the configuration, the database URL
// and the token. The subcommands run out of process: they change the roots
// in the database and the token and publish a configuration revision, and
// the running replicas pick up the roots on their own (edgeLinkTrustTTL),
// but each replica keeps its cached control plane certificate until its
// regular renewal. After an emergency rotation every replica therefore has
// to be restarted before the compromised root is retired (ADR-0047
// amendment of 2026-12-31).
const (
	caStatusCommand = "ca-status"
	rotateCACommand = "rotate-ca"
	retireCACommand = "retire-ca"
)

// componentCAs is the part of WS11's PKI service the CA subcommands use.
type componentCAs interface {
	ComponentCAs(ctx context.Context) ([]pki.ComponentCA, error)
	RotateComponentCA(ctx context.Context, opts pki.RotateCAOptions) (pki.ComponentCA, error)
	RetireComponentCA(ctx context.Context, id uuid.UUID, opts pki.RetireCAOptions) error
}

// openComponentCAs opens WS11's PKI service for a CA subcommand from the
// configuration at path (or the one the environment names) and returns it
// with the function that releases it. Tests replace it to run the
// subcommands against an in-process service.
var openComponentCAs = func(ctx context.Context, name, path string, lookupEnv func(string) (string, bool)) (componentCAs, func(), error) {
	cfg, err := loadPKICommandConfig(name, path, lookupEnv)
	if err != nil {
		return nil, nil, err
	}
	keys, err := pki.NewPKCS11KeyStore(cfg.KeyProvider.PKCS11)
	if err != nil {
		return nil, nil, err
	}
	pool, err := pgxpool.New(ctx, cfg.Database.URL)
	if err != nil {
		_ = keys.Close()
		return nil, nil, fmt.Errorf("database: %w", err)
	}
	closeAll := func() { pool.Close(); _ = keys.Close() }
	sink, err := audit.New(pool, audit.Options{})
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	// The same WS11 configuration as a control plane replica's (core.go
	// sets no CA lifetimes), so the publish window and retire_after match.
	svc, err := pki.New(pki.Config{}, caCommandDeps(pool, keys, sink, cliLogger(name)))
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	return svc, closeAll, nil
}

// caCommandDeps are the WS11 dependencies of the CA subcommands: like a
// replica's, a change publishes a configuration revision (ADR-0047
// decisions 2 and 4), so data planes get the new trust bundle at once.
func caCommandDeps(pool *pgxpool.Pool, keys pki.KeyStore, sink contracts.AuditSink, logger *slog.Logger) pki.Deps {
	return pki.Deps{DB: pool, Keys: keys, Audit: sink, Logger: logger,
		Notifier: configdist.Notifier{Store: store.New(pool)}}
}

// caFlagValues are the flags of the CA subcommands; the operator flags are
// registered for rotate-ca and retire-ca, the force flags for retire-ca.
type caFlagValues struct {
	config, operator, reason, confirm *string
	emergency, force                  *bool
}

func newSubcommandFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(component+" pki "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseCAArgs(name string, args []string, want int) ([]string, caFlagValues, error) {
	fs := newSubcommandFlags(name)
	empty, off := "", false
	f := caFlagValues{config: fs.String("config", "", "path to the YAML configuration file"),
		operator: &empty, reason: &empty, confirm: &empty, emergency: &off, force: &off}
	if name != caStatusCommand {
		f.operator = fs.String("operator", "", "the person taking this step (required, audited)")
		f.reason = fs.String("reason", "", "why the step is taken (required, audited)")
	}
	switch name {
	case rotateCACommand:
		f.emergency = fs.Bool("emergency", false, "compromise mode: the new root signs at once (rays must enroll again)")
	case retireCACommand:
		f.force = fs.Bool("force", false, "retire before retire_after and while certificates of the root are valid")
		f.confirm = fs.String("confirm-fingerprint", "", "the root's fingerprint from ca-status, required with -force")
	}
	rest, err := parseInterspersed(fs, args)
	if err != nil {
		return nil, f, fmt.Errorf("pki %s: %w", name, err)
	}
	if len(rest) != want {
		if want == 0 {
			return nil, f, fmt.Errorf("pki %s: unexpected arguments %v", name, rest)
		}
		return nil, f, fmt.Errorf("pki %s: want %d argument(s), got %d", name, want, len(rest))
	}
	if name == caStatusCommand {
		return rest, f, nil
	}
	*f.operator, *f.reason = strings.TrimSpace(*f.operator), strings.TrimSpace(*f.reason)
	if *f.operator == "" || *f.reason == "" {
		return nil, f, fmt.Errorf("pki %s: -operator and -reason are required; the audit entry names who took the step and why", name)
	}
	if *f.force && strings.TrimSpace(*f.confirm) == "" {
		return nil, f, fmt.Errorf("pki %s: -force needs -confirm-fingerprint with the root's fingerprint from %s", name, caStatusCommand)
	}
	if !*f.force && *f.confirm != "" {
		return nil, f, fmt.Errorf("pki %s: -confirm-fingerprint is only used with -force", name)
	}
	return rest, f, nil
}

// withComponentCAs runs fn with the PKI service for the subcommand name.
func withComponentCAs(ctx context.Context, name string, f caFlagValues, lookupEnv func(string) (string, bool), fn func(componentCAs) error) error {
	svc, release, err := openComponentCAs(ctx, name, *f.config, lookupEnv)
	if err != nil {
		return err
	}
	defer release()
	return fn(svc)
}

func runCAStatus(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	_, f, err := parseCAArgs(caStatusCommand, args, 0)
	if err != nil {
		return err
	}
	return withComponentCAs(ctx, caStatusCommand, f, lookupEnv, func(svc componentCAs) error {
		cas, err := liveRoots(ctx, svc, caStatusCommand)
		if err != nil {
			return err
		}
		return writeComponentCAs(stdout, cas)
	})
}

func runRotateCA(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	_, f, err := parseCAArgs(rotateCACommand, args, 0)
	if err != nil {
		return err
	}
	return withComponentCAs(ctx, rotateCACommand, f, lookupEnv, func(svc componentCAs) error {
		// RotateComponentCA would create a first root; that is the first
		// start's job (section 5.14).
		if _, err := liveRoots(ctx, svc, rotateCACommand); err != nil {
			return err
		}
		root, err := svc.RotateComponentCA(ctx, pki.RotateCAOptions{
			CAOperatorAction: pki.CAOperatorAction{Operator: *f.operator, Reason: *f.reason}, Emergency: *f.emergency})
		if err != nil {
			return caError(rotateCACommand, err)
		}
		if _, err := fmt.Fprintf(stdout, "%s\nid %s, phase %s, signs from %s\n", root.Fingerprint, root.ID, root.Phase, stamp(&root.SignFrom)); err != nil {
			return err
		}
		if *f.emergency {
			_, err = fmt.Fprintf(stdout, `The new root signs now. Next steps, in this order (ADR-0047 decision 7):
  1. Restart ALL control plane replicas (kubectl rollout restart), so they drop their certificates of the compromised root.
     This command ran out of process and could not do that for them.
  2. Set dataplane.edge.joinCAFingerprint to the fingerprint above and run helm upgrade.
     The data planes join again with the new pin; their edge link certificates follow a switch only at their next renewal.
  3. Wait until the rays have moved to the new root: rays that apply signed root rotations renew from it within
     5 minutes. A ray has moved when certificate.not_after in GET /api/admin/v1/rays is later than the "signs from"
     time above plus the ray certificate lifetime (docs/operations/certificates.md, emergency steps).
  4. Retire the compromised root: %[1]s pki %[2]s <id> -force -confirm-fingerprint <fingerprint> -operator <name> -reason <text>.
  5. Enroll again every ray that was reachable through a possibly compromised data plane during the compromise,
     every ray built before ADR-0094, and every ray that had not moved in step 3 (ADR-0094 decision 3.10).
`, component, retireCACommand)
			return err
		}
		_, err = fmt.Fprintf(stdout, `The new root is in the trust bundle now and signs from the time above. Control plane replicas read it within a
minute, data planes get it with the configuration revision published now and at their next renewal, and
enrollment responses carry it. Rays of this release follow the signed root rotation messages (ADR-0094) and need
no new enrollment; enroll rays built before ADR-0094 again before the switch. Change
dataplane.edge.joinCAFingerprint to the fingerprint above and run helm upgrade at any time before the old root's
retire_after; a data plane pinned to either root can join until then. Follow the rotation with %s pki %s.
`, component, caStatusCommand)
		return err
	})
}

func runRetireCA(ctx context.Context, args []string, lookupEnv func(string) (string, bool), stdout io.Writer) error {
	rest, f, err := parseCAArgs(retireCACommand, args, 1)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(rest[0])
	if err != nil {
		return fmt.Errorf("pki %s: %q is not a root ID from %s", retireCACommand, rest[0], caStatusCommand)
	}
	return withComponentCAs(ctx, retireCACommand, f, lookupEnv, func(svc componentCAs) error {
		cas, err := liveRoots(ctx, svc, retireCACommand)
		if err != nil {
			return err
		}
		for _, c := range cas {
			if c.ID == id && c.Phase == pki.CAPhaseRetired {
				_, err := fmt.Fprintf(stdout, "component CA root %s is already retired; nothing changed\n", id)
				return err
			}
		}
		opts := pki.RetireCAOptions{CAOperatorAction: pki.CAOperatorAction{Operator: *f.operator, Reason: *f.reason},
			Force: *f.force, ConfirmFingerprint: strings.TrimSpace(*f.confirm)}
		if err := svc.RetireComponentCA(ctx, id, opts); err != nil {
			return caError(retireCACommand, err)
		}
		_, err = fmt.Fprintf(stdout, "component CA root %s retired; its key is destroyed and it leaves the trust bundle\n", id)
		return err
	})
}

// caError names WS11's problem code, such as component_ca_retire_too_early
// (ADR-0047 decision 6), next to its message.
func caError(name string, err error) error {
	var pe *problem.Error
	if errors.As(err, &pe) && pe.Code != "" {
		return fmt.Errorf("pki %s: %w (%s)", name, err, pe.Code)
	}
	return fmt.Errorf("pki %s: %w", name, err)
}

// liveRoots lists the roots and refuses before the control plane created
// the internal CA.
func liveRoots(ctx context.Context, svc componentCAs, name string) ([]pki.ComponentCA, error) {
	cas, err := svc.ComponentCAs(ctx)
	if err != nil {
		return nil, fmt.Errorf("pki %s: %w", name, err)
	}
	if len(cas) == 0 {
		return nil, fmt.Errorf("pki %s: the internal CA does not exist yet; start the control plane once", name)
	}
	return cas, nil
}

func writeComponentCAs(w io.Writer, cas []pki.ComponentCA) error {
	if len(cas) == 0 {
		return errors.New("pki ca-status: no component CA root")
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tPHASE\tFINGERPRINT\tSIGN FROM\tNOT AFTER\tRETIRE AFTER\tVALID LEAVES\tRETIRED")
	for _, c := range cas {
		leaves := "-"
		if c.Phase == pki.CAPhasePrevious {
			leaves = fmt.Sprint(c.ValidLeaves)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.ID, c.Phase, c.Fingerprint, stamp(&c.SignFrom),
			stamp(&c.NotAfter), stamp(c.RetireAfter), leaves, stamp(c.RetiredAt))
	}
	return tw.Flush()
}
