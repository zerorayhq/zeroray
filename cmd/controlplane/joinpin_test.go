package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/coretest"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/edgelink"
	"github.com/zerorayhq/zeroray/internal/controlplane/pki"
)

// testClock is a movable clock for WS11's service.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// joinRootLog records the root fingerprints the dialer logs for accepted
// joins, by address.
type joinRootLog struct {
	mu    sync.Mutex
	roots map[string]string
}

func (l *joinRootLog) Enabled(context.Context, slog.Level) bool { return true }
func (l *joinRootLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *joinRootLog) WithGroup(string) slog.Handler            { return l }

func (l *joinRootLog) Handle(_ context.Context, r slog.Record) error {
	if r.Level != slog.LevelDebug || !strings.HasPrefix(r.Message, "data plane join accepted") {
		return nil
	}
	var addr, root string
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "address":
			addr = a.Value.String()
		case "root_fingerprint":
			root = a.Value.String()
		}
		return true
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roots[addr] = root
	return nil
}

func (l *joinRootLog) root(addr string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.roots[addr]
}

// TestComponentCARotationJoinPin_FR_CRT_05 proves the control plane side of
// the data plane join pin across a component CA root rotation (ADR-0047
// "Data plane join pin", #425, FR-CRT-04): WS4 data plane replicas pinned
// to the old root and to the new root join through the real edge link
// dialer with WS11's CA over real TLS, during the publish window, after
// the switch on a replica whose control plane certificate is still on the
// old root, and after the switch on a replica whose certificate is already
// on the new root. The control plane certificate chains to one root only,
// so in each of these phases one of the two pins is served by a join
// certificate of the other root. After the old root retires, the old pin
// is refused and the new pin joins.
func TestComponentCARotationJoinPin_FR_CRT_05(t *testing.T) {
	pool := coretest.StartDB(t)
	ctx := context.Background()
	sink, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// The clock starts in the past, so every certificate issued while it
	// moves through the rotation is valid in real time for the data
	// planes' TLS verification.
	clk := &testClock{t: time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)}
	svc, err := pki.New(pki.Config{AllowSoftwareKeys: true, CAPublishWindow: time.Hour},
		pki.Deps{DB: pool, Keys: pki.NewMemoryKeyStore(), Audit: sink, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	token := func() string {
		t.Helper()
		kind := adminapi.EnrollmentTokenCreateKindDataplane
		resp, err := svc.AdminHandlers().CreateEnrollmentToken(ctx, adminapi.CreateEnrollmentTokenRequestObject{Body: &adminapi.EnrollmentTokenCreate{Kind: &kind}})
		if err != nil {
			t.Fatal(err)
		}
		issued, ok := resp.(adminapi.CreateEnrollmentToken201JSONResponse)
		if !ok {
			t.Fatalf("create token: %T", resp)
		}
		return issued.Body.Token
	}
	roots, err := svc.ComponentCAs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot := roots[0]
	operator := pki.CAOperatorAction{Operator: "ops@example.com", Reason: "join pin test"}
	newRoot, err := svc.RotateComponentCA(ctx, pki.RotateCAOptions{CAOperatorAction: operator})
	if err != nil {
		t.Fatal(err)
	}
	pin := func(fp string) []byte {
		b, err := hex.DecodeString(fp)
		if err != nil || len(b) != sha256.Size {
			t.Fatalf("fingerprint %q", fp)
		}
		return b
	}
	// cpRoot is the root the regular control plane certificate of replica
	// chains to.
	cpRoot := func(replica string) string {
		t.Helper()
		c, err := svc.ControlPlaneCertificate(ctx, replica)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []pki.ComponentCA{oldRoot, newRoot} {
			if chainsTo(c.Leaf, rootPool(t, r), x509.ExtKeyUsageClientAuth) {
				return r.Fingerprint
			}
		}
		t.Fatal("control plane certificate chains to neither root")
		return ""
	}
	// dial runs replica's edge link dialer, wired as edgeLink wires it,
	// against targets until the test step ends.
	dial := func(replica string, log *joinRootLog, targets ...string) func() {
		t.Helper()
		tlsCfg, _, err := edgeLinkTLS(&Config{}, replica, svc, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		lis := edgelink.NewListener()
		go func() {
			for {
				c, err := lis.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		d := &edgelink.Dialer{Targets: targets, TLS: tlsCfg, Listener: lis, Join: svc,
			JoinCertificates: joinCertificates(svc, replica, slog.New(slog.DiscardHandler)), Logger: slog.New(log)}
		dctx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); _ = d.Run(dctx) }()
		return func() { cancel(); <-done; _ = lis.Close() }
	}
	// bothPinsJoin joins a data plane pinned to the old root and one pinned
	// to the new root through replica, and checks the root each accepted.
	bothPinsJoin := func(phase, replica string) {
		t.Helper()
		oldLL, oldAddr, _ := joiningListener(t, "dp-old-"+phase, token(), pin(oldRoot.Fingerprint))
		newLL, newAddr, _ := joiningListener(t, "dp-new-"+phase, token(), pin(newRoot.Fingerprint))
		log := &joinRootLog{roots: map[string]string{}}
		stop := dial(replica, log, oldAddr, newAddr)
		defer stop()
		eventually(t, phase+": both pinned data planes to join", func() bool {
			return oldLL.Identity.Joined() && newLL.Identity.Joined()
		})
		if got := log.root(oldAddr); got != oldRoot.Fingerprint {
			t.Fatalf("%s: old pin accepted root %q, want %s", phase, got, oldRoot.Fingerprint)
		}
		if got := log.root(newAddr); got != newRoot.Fingerprint {
			t.Fatalf("%s: new pin accepted root %q, want %s", phase, got, newRoot.Fingerprint)
		}
	}

	// Publish: the control plane certificate is still on the old root.
	if got := cpRoot("cp-0"); got != oldRoot.Fingerprint {
		t.Fatalf("publish: cp-0 certificate on root %s", got)
	}
	bothPinsJoin("publish", "cp-0")

	// Switch: cp-0 keeps its old-root certificate until its renewal; cp-1
	// (a replica that renewed or restarted) has a new-root one.
	clk.Add(time.Hour + time.Second)
	if roots, err := svc.ComponentCAs(ctx); err != nil || roots[0].Phase != pki.CAPhaseCurrent || roots[1].Phase != pki.CAPhasePrevious {
		t.Fatalf("roots after the switch: %+v, %v", roots, err)
	}
	if got := cpRoot("cp-0"); got != oldRoot.Fingerprint {
		t.Fatalf("switch: cp-0 certificate on root %s", got)
	}
	bothPinsJoin("switch-old-cert", "cp-0")
	if got := cpRoot("cp-1"); got != newRoot.Fingerprint {
		t.Fatalf("switch: cp-1 certificate on root %s", got)
	}
	bothPinsJoin("switch-new-cert", "cp-1")

	// Retire: the old pin is refused, the new pin joins.
	if err := svc.RetireComponentCA(ctx, oldRoot.ID, pki.RetireCAOptions{CAOperatorAction: operator, Force: true,
		ConfirmFingerprint: oldRoot.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	oldLL, oldAddr, accepted := joiningListener(t, "dp-old-retired", token(), pin(oldRoot.Fingerprint))
	newLL, newAddr, _ := joiningListener(t, "dp-new-retired", token(), pin(newRoot.Fingerprint))
	log := &joinRootLog{roots: map[string]string{}}
	stop := dial("cp-0", log, oldAddr, newAddr)
	defer stop()
	eventually(t, "retired: the new-pinned data plane to join", func() bool { return newLL.Identity.Joined() })
	if got := log.root(newAddr); got != newRoot.Fingerprint {
		t.Fatalf("retired: new pin accepted root %q", got)
	}
	eventually(t, "retired: repeated dials of the old-pinned data plane", func() bool { return accepted.Load() >= 3 })
	if oldLL.Identity.Joined() {
		t.Fatal("retired: a data plane pinned to the retired root joined")
	}
}

// warnRecords counts warning records.
type warnRecords struct {
	mu sync.Mutex
	n  int
}

func (w *warnRecords) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (w *warnRecords) WithAttrs([]slog.Attr) slog.Handler           { return w }
func (w *warnRecords) WithGroup(string) slog.Handler                { return w }
func (w *warnRecords) Handle(context.Context, slog.Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.n++
	return nil
}

// TestJoinCertificatesWiring_FR_CRT_05: WS11's service provides the join
// certificates without a warning; a PKI without them leaves the dialer on
// the regular certificate and says so once (ADR-0047, FR-CRT-04).
func TestJoinCertificatesWiring_FR_CRT_05(t *testing.T) {
	var w warnRecords
	if joinCertificates(&pki.Service{}, "cp-0", slog.New(&w)) == nil || w.n != 0 {
		t.Fatalf("pki.Service: no join certificates or %d warnings", w.n)
	}
	if joinCertificates(struct{ PKI }{}, "cp-0", slog.New(&w)) != nil || w.n != 1 {
		t.Fatalf("PKI without join certificates: %d warnings, want 1", w.n)
	}
}
