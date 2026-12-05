// Package siem exports the audit chain to SIEM systems over RFC 5424
// syslog, in ArcSight CEF or a structured key-value format, at least once
// and in chain order with a persistent cursor per destination, and serves
// the SIEM destinations area of the Admin API (section 5.10,
// api/spec/audit-cef-mapping.md sections 3 to 5, FR-AUD-04, ADR-0037).
package siem

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// exportLockKey is the first key of the per-destination session advisory
// lock that makes one replica the exporter of a destination ("osie").
const exportLockKey int32 = 0x6f736965

// Defaults (ADR-0037).
const (
	DefaultBatchSize    = 500
	DefaultPollInterval = 500 * time.Millisecond
	DefaultMaxBackoff   = 30 * time.Second
	// DefaultLockSessions is the number of export lock sessions per
	// replica, which bounds the destinations one replica exports at a time.
	DefaultLockSessions = 8
	// MaxLockSessions bounds Deps.LockSessions.
	MaxLockSessions = 1000
	// lockSlotWait is how long a destination waits for a free lock
	// session before it updates its backlog and waits again.
	lockSlotWait = 10 * time.Second
	// lockOpenWait bounds opening a lock session once a slot is free.
	lockOpenWait  = 10 * time.Second
	dialTimeout   = 10 * time.Second
	writeTimeout  = 30 * time.Second
	maxUDPMessage = 65000
	checkTimeout  = 2 * time.Millisecond
	unlockTimeout = 5 * time.Second
)

// Deps are the dependencies of the SIEM export.
type Deps struct {
	// Pool connects as the runtime role; it reads audit_events and owns the
	// SIEM tables.
	Pool *pgxpool.Pool
	// Audit receives system.siem_delivery state changes (Append) and the
	// admin events of destination changes, in the transaction of the change
	// (AppendTx). *audit.Store implements it.
	Audit AuditSink
	// Version is the control plane version in the CEF header.
	Version string
	// Hostname is HOSTNAME of the syslog header; empty means os.Hostname.
	Hostname string
	Logger   *slog.Logger
	// Backlog is zeroray_controlplane_siem_backlog_events{endpoint} from
	// WS10's metric set (metrics.ControlPlane.SIEMBacklog, ADR-0030), which
	// owns its registration. When nil, the gauge is created here and
	// registered with Metrics.
	Backlog *prometheus.GaugeVec
	// Metrics registers the gauge created here (tests and hosts without
	// the WS10 metric set). Nil registers nothing.
	Metrics prometheus.Registerer
	Now     func() time.Time
	// BatchSize, PollInterval and MaxBackoff tune delivery.
	BatchSize    int
	PollInterval time.Duration
	MaxBackoff   time.Duration
	// LockSessions is the number of database connections, beyond Pool,
	// that hold the export locks of this replica: one per destination this
	// replica exports. Destinations beyond it wait for a free session.
	// Zero means DefaultLockSessions (ADR-0037 item 7).
	LockSessions int
	// RootCAs is the trust for destinations without their own CA bundle;
	// nil means the system roots.
	RootCAs *x509.CertPool
	// AllowTLS12 lets tcp_tls destinations negotiate TLS 1.2 with AEAD
	// suites only, for legacy receivers (NFR-SEC-01). The default is TLS
	// 1.3 only. It applies to every destination until the contract has a
	// per-destination setting (ADR-0037 item 11).
	AllowTLS12 bool
}

// AuditSink is the audit store as the SIEM service uses it.
type AuditSink interface {
	contracts.AuditSink
	AppendTx(ctx context.Context, tx pgx.Tx, records []*commonv1.AuditRecord) error
}

var _ AuditSink = (*audit.Store)(nil)

// Service implements contracts.SIEMDestinationsHandlers and runs the
// exporters.
type Service struct {
	d       Deps
	log     *slog.Logger
	now     func() time.Time
	backlog *prometheus.GaugeVec
	host    string
	wake    chan struct{}
	// pause waits between lock attempts of export; tests replace it.
	pause func(context.Context, time.Duration)
	// slotWait bounds one wait for a free lock session; tests shorten it.
	slotWait time.Duration
	// openWait bounds taking a lock session from the pool, opening it if
	// needed, once a slot is free.
	openWait time.Duration
	// slots holds one token per lock session in use by a destination. A
	// destination takes a token before it takes a session from the lock
	// pool and gives it back with the session, so waiting for a session
	// another destination uses is told apart from failing to open one.
	slots chan struct{}
}

// New returns the SIEM export service.
func New(d Deps) (*Service, error) {
	if d.Pool == nil || d.Audit == nil {
		return nil, errors.New("siem: pool and audit sink are required")
	}
	s := &Service{d: d, log: d.Logger, now: d.Now, wake: make(chan struct{}, 1), pause: sleep, slotWait: lockSlotWait, openWait: lockOpenWait}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.d.BatchSize <= 0 {
		s.d.BatchSize = DefaultBatchSize
	}
	if s.d.PollInterval <= 0 {
		s.d.PollInterval = DefaultPollInterval
	}
	if s.d.MaxBackoff <= 0 {
		s.d.MaxBackoff = DefaultMaxBackoff
	}
	if s.d.LockSessions <= 0 {
		s.d.LockSessions = DefaultLockSessions
	}
	if s.d.LockSessions > MaxLockSessions {
		return nil, fmt.Errorf("siem: lock sessions %d above the maximum %d", s.d.LockSessions, MaxLockSessions)
	}
	s.slots = make(chan struct{}, s.d.LockSessions)
	if s.d.Version == "" {
		s.d.Version = "0.0.0"
	}
	s.host = d.Hostname
	if s.host == "" {
		s.host, _ = os.Hostname()
	}
	s.host = sanitizeHostname(s.host)
	s.backlog = d.Backlog
	if s.backlog == nil {
		s.backlog = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: telemetry.Name("controlplane", "siem_backlog", "events"),
			Help: "Events not yet delivered per SIEM destination.",
		}, []string{"endpoint"})
	}
	if d.Backlog == nil && d.Metrics != nil {
		if err := d.Metrics.Register(s.backlog); err != nil {
			return nil, fmt.Errorf("siem: register metrics: %w", err)
		}
	}
	return s, nil
}

// sanitizeHostname keeps the RFC 5424 HOSTNAME printable US-ASCII, at most
// 255 characters, or "-".
func sanitizeHostname(h string) string {
	out := make([]byte, 0, len(h))
	for i := 0; i < len(h) && len(out) < 255; i++ {
		if c := h[i]; c >= 33 && c <= 126 {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return string(out)
}

// kick asks Run to reconcile the workers now.
func (s *Service) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

type worker struct {
	version int64
	cancel  context.CancelFunc
	done    chan struct{}
}

// Run keeps one exporter per enabled destination running until ctx ends.
// A destination that changes is restarted with its new settings; the
// cursor carries over. The export lock sessions live in a pool of their
// own that Run opens and closes after every exporter stopped.
func (s *Service) Run(ctx context.Context) error {
	locks, err := s.newLockPool()
	if err != nil {
		return err
	}
	defer locks.Close()
	workers := map[string]*worker{}
	defer func() {
		for _, w := range workers {
			w.cancel()
			<-w.done
		}
	}()
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		if err := s.reconcile(ctx, workers, locks); err != nil && ctx.Err() == nil {
			s.log.ErrorContext(ctx, "SIEM export: reading destinations failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-s.wake:
		}
	}
}

func (s *Service) reconcile(ctx context.Context, workers map[string]*worker, locks *pgxpool.Pool) error {
	rows, err := s.d.Pool.Query(ctx, `SELECT `+destColumns+destFromWhere+` WHERE d.enabled`)
	if err != nil {
		return err
	}
	var want []destination
	for rows.Next() {
		var d destination
		if err := rows.Scan(d.dest()...); err != nil {
			rows.Close()
			return err
		}
		want = append(want, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, d := range want {
		keep[d.ID] = true
		if w, ok := workers[d.ID]; ok && w.version == d.Version {
			continue
		} else if ok {
			w.cancel()
			<-w.done
		}
		wctx, cancel := context.WithCancel(ctx)
		w := &worker{version: d.Version, cancel: cancel, done: make(chan struct{})}
		workers[d.ID] = w
		go func(d destination) {
			defer close(w.done)
			s.export(wctx, d, locks)
		}(d)
	}
	for id, w := range workers {
		if !keep[id] {
			w.cancel()
			<-w.done
			delete(workers, id)
			s.backlog.DeleteLabelValues(id)
		}
	}
	return nil
}

func lockKey(id string) int32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return int32(h.Sum32()) // #nosec G115 -- a hash; wrapping is intended.
}

// newLockPool returns the pool of export lock sessions: the shared pool's
// configuration, hooks included, capped at LockSessions connections and
// opening none ahead of use. It is separate from Deps.Pool, so a
// destination that sits idle or retries an unreachable receiver holds no
// connection of the shared pool and cannot starve the rest of the control
// plane, and the number of database connections the export adds per
// replica is bounded (ADR-0037 item 7).
func (s *Service) newLockPool() (*pgxpool.Pool, error) {
	cfg := s.d.Pool.Config()
	cfg.MaxConns = int32(s.d.LockSessions) // #nosec G115 -- bounded in New.
	cfg.MinConns, cfg.MinIdleConns = 0, 0
	p, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		return nil, fmt.Errorf("siem: lock session pool: %w", err)
	}
	return p, nil
}

// errNoLockSession reports that every export lock session of this replica
// is in use by other destinations.
var errNoLockSession = errors.New("all export lock sessions of this replica are in use")

// lockSession takes a lock session from locks. It waits at most slotWait
// for a slot, which another destination holds while it uses or opens its
// session; finding none is errNoLockSession. With a slot, a session is
// free for this destination, so failing to get one from locks within
// openWait is an error of opening the session. The pool's own statistics
// cannot tell the two apart: a session another destination is still
// opening counts as constructing, not acquired. The caller gives the
// session back with releaseSession.
func (s *Service) lockSession(ctx context.Context, locks *pgxpool.Pool) (*pgxpool.Conn, error) {
	wait := time.NewTimer(s.slotWait)
	defer wait.Stop()
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-wait.C:
		return nil, errNoLockSession
	}
	actx, cancel := context.WithTimeout(ctx, s.openWait)
	defer cancel()
	conn, err := locks.Acquire(actx)
	if err != nil {
		<-s.slots
		return nil, err
	}
	return conn, nil
}

// releaseSession returns a lock session to its pool and frees its slot.
func (s *Service) releaseSession(conn *pgxpool.Conn) {
	conn.Release()
	<-s.slots
}

// export runs the delivery loop of one destination while this replica
// holds its advisory lock. The lock is a session lock on a connection of
// locks; delivery reads and moves the cursor on that connection and
// re-checks the lock before every send, so a replica whose lock session
// ended stops before writing (ADR-0037 item 7). Event reads and failure
// bookkeeping borrow a connection of the shared pool per statement.
//
// The lock session relies on pgx's default dialer, which enables TCP
// keepalive, to notice a half-open connection to the database; until then
// the session counts as held, and the lock check before each send fails
// once the connection is found dead.
//
// A failure to open the lock session or to take the lock is logged and
// audited when it starts and recorded in the destination's last error and
// backlog every time; the next attempt backs off exponentially. While
// every lock session is in use by other destinations, the destination
// waits for one to come free; that is logged once per wait and shows in
// the backlog, but is not recorded as an error of the destination, which
// another replica may be exporting.
func (s *Service) export(ctx context.Context, d destination, locks *pgxpool.Pool) {
	failing, waiting := false, false
	backoff := min(time.Second, s.d.MaxBackoff)
	retry := func(err error) {
		s.recordError(ctx, d, fmt.Errorf("replica %s: %w", s.host, err), !failing)
		failing = true
		s.backlogFromCursor(ctx, d.ID)
		s.pause(ctx, backoff)
		backoff = min(backoff*2, s.d.MaxBackoff)
	}
	for ctx.Err() == nil {
		conn, err := s.lockSession(ctx, locks)
		if errors.Is(err, errNoLockSession) {
			if !waiting {
				s.log.WarnContext(ctx, "SIEM export: waiting for a free export lock session; raise siem.lock_sessions",
					"destination", d.ID, "lock_sessions", s.d.LockSessions)
				waiting = true
			}
			s.backlogFromCursor(ctx, d.ID)
			continue // waiting for a session is the backoff
		}
		if err != nil {
			if ctx.Err() == nil {
				retry(fmt.Errorf("opening the export lock session: %w", err))
			}
			continue
		}
		waiting = false
		var got bool
		if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1, $2)`, exportLockKey, lockKey(d.ID)).Scan(&got); err != nil {
			s.releaseSession(conn)
			if ctx.Err() == nil {
				retry(fmt.Errorf("taking the export lock: %w", err))
			}
			continue
		}
		if !got {
			// Another replica exports this destination; give the session
			// back at once for the destinations this replica can export.
			s.releaseSession(conn)
			s.pause(ctx, 5*time.Second)
			continue
		}
		backoff = min(time.Second, s.d.MaxBackoff)
		failing = s.deliver(ctx, d, conn, failing)
		s.unlock(ctx, d, conn)
		// deliver returns when the lock session failed, the cursor row is
		// missing or another writer moved the cursor; wait before trying
		// again instead of spinning.
		s.pause(ctx, s.d.PollInterval)
	}
}

// unlock releases the export lock, returns the session to its pool and
// frees its slot. When the unlock fails, the session is closed, which
// releases its locks, and the pool drops it.
func (s *Service) unlock(ctx context.Context, d destination, conn *pgxpool.Conn) {
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unlockTimeout)
	defer cancel()
	if _, err := conn.Exec(uctx, `SELECT pg_advisory_unlock($1, $2)`, exportLockKey, lockKey(d.ID)); err != nil {
		_ = conn.Conn().Close(uctx)
	}
	s.releaseSession(conn)
}

// backlogFromCursor updates the backlog gauge of a destination this
// replica cannot deliver to right now, reading the cursor through the
// shared pool.
func (s *Service) backlogFromCursor(ctx context.Context, id string) {
	if c, err := s.cursor(ctx, s.d.Pool, id); err == nil {
		s.updateBacklog(ctx, id, c)
	}
}

// lockQuerier runs the cursor statements on the lock session.
type lockQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// holdsLock reports whether the lock session still holds the export lock
// of the destination.
func holdsLock(ctx context.Context, q lockQuerier, id string) (bool, error) {
	var held bool
	err := q.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND pid = pg_backend_pid() AND classid = $1::oid AND objid = $2::oid AND objsubid = 2)`,
		int64(uint32(exportLockKey)), int64(uint32(lockKey(id)))).Scan(&held) // #nosec G115 -- oids are the unsigned keys.
	return held, err
}

// sender writes framed syslog messages to one destination.
type sender interface {
	send(ctx context.Context, msgs [][]byte) error
	// check reports whether the destination still holds the connection
	// open after a send, so the cursor only moves past events written to
	// a live receiver.
	check() error
	close()
}

type tcpSender struct {
	c net.Conn
	w *bufio.Writer
}

// send writes RFC 5425 octet-counted frames and flushes. Ending ctx
// interrupts a blocked write.
func (t *tcpSender) send(ctx context.Context, msgs [][]byte) error {
	_ = t.c.SetWriteDeadline(time.Now().Add(writeTimeout))
	stop := context.AfterFunc(ctx, func() { _ = t.c.SetWriteDeadline(time.Now()) })
	defer stop()
	for _, m := range msgs {
		if _, err := t.w.WriteString(strconv.Itoa(len(m)) + " "); err != nil {
			return err
		}
		if _, err := t.w.Write(m); err != nil {
			return err
		}
	}
	return t.w.Flush()
}

// check reads with a short deadline: a timeout means the receiver keeps
// the connection open; EOF or a reset means it went away and the batch
// may not have reached it. Syslog receivers send nothing, so any data
// read is discarded.
func (t *tcpSender) check() error {
	_ = t.c.SetReadDeadline(time.Now().Add(checkTimeout))
	defer func() { _ = t.c.SetReadDeadline(time.Time{}) }()
	var buf [512]byte
	_, err := t.c.Read(buf[:])
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		return nil
	}
	return fmt.Errorf("destination closed the connection: %w", err)
}

func (t *tcpSender) close() { _ = t.c.Close() }

type udpSender struct{ c net.Conn }

// send writes one datagram per message (RFC 5426), truncating long
// messages at a UTF-8 character boundary.
func (u *udpSender) send(ctx context.Context, msgs [][]byte) error {
	for _, m := range msgs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		m = truncateUTF8(m, maxUDPMessage)
		if _, err := u.c.Write(m); err != nil {
			return err
		}
	}
	return nil
}

// check has nothing to check: UDP delivery is best effort (RFC 5426).
func (u *udpSender) check() error { return nil }

func (u *udpSender) close() { _ = u.c.Close() }

// truncateUTF8 cuts m to at most n bytes without splitting a UTF-8
// sequence.
func truncateUTF8(m []byte, n int) []byte {
	if len(m) <= n {
		return m
	}
	for n > 0 && !utf8.RuneStart(m[n]) {
		n--
	}
	return m[:n]
}

// tls12AEADSuites are the TLS 1.2 suites allowed with AllowTLS12: ECDHE
// with AES-GCM or ChaCha20-Poly1305 (NFR-SEC-01).
var tls12AEADSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

func (s *Service) dial(ctx context.Context, d destination) (sender, error) {
	addr := net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	if d.Transport == "udp" {
		c, err := dialer.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		return &udpSender{c: c}, nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: d.Host, RootCAs: s.d.RootCAs}
	if s.d.AllowTLS12 {
		cfg.MinVersion = tls.VersionTLS12
		cfg.CipherSuites = tls12AEADSuites
	}
	if d.ServerName != nil {
		cfg.ServerName = *d.ServerName
	}
	if d.CA != nil {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(*d.CA))
		cfg.RootCAs = pool
	}
	td := &tls.Dialer{NetDialer: dialer, Config: cfg}
	c, err := td.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return &tcpSender{c: c, w: bufio.NewWriterSize(c, 256<<10)}, nil
}

// deliver sends batches from the cursor until ctx ends or this replica
// loses the export lock. The cursor moves only after a batch was written
// and the connection checked; a failed batch is retried from the cursor
// with exponential backoff, so no event is lost and order is kept (at
// least once; ADR-0037). Cursor reads, the lock check before each send
// and the compare-and-set of the cursor run on the lock session; a
// compare-and-set that matches no row means another writer moved the
// cursor, and delivery stops. wasFailing says that delivery was already
// recorded as failing; failing reports the state delivery ends in, so the
// start and the end of a failure are each audited once.
func (s *Service) deliver(ctx context.Context, d destination, lock lockQuerier, wasFailing bool) (failing bool) {
	var snd sender
	defer func() {
		if snd != nil {
			snd.close()
		}
	}()
	backoff := min(time.Second, s.d.MaxBackoff)
	failing = wasFailing
	fail := func(err error) {
		s.recordError(ctx, d, err, !failing)
		failing = true
		sleep(ctx, backoff)
		backoff = min(backoff*2, s.d.MaxBackoff)
	}
	for ctx.Err() == nil {
		cursor, err := s.cursor(ctx, lock, d.ID)
		if err != nil {
			if ctx.Err() == nil {
				s.log.ErrorContext(ctx, "SIEM export: reading the cursor failed", "destination", d.ID, "error", err)
			}
			return // the lock session may be gone; export re-acquires
		}
		batch, last, lastID, err := s.batch(ctx, d, cursor)
		if err != nil {
			// An event that cannot be read or rendered stops delivery at
			// the cursor (nothing is skipped); it is recorded and audited.
			if ctx.Err() != nil {
				return
			}
			fail(fmt.Errorf("reading or rendering events: %w", err))
			continue
		}
		s.updateBacklog(ctx, d.ID, cursor)
		if last == cursor {
			sleep(ctx, s.d.PollInterval)
			continue
		}
		if len(batch) > 0 {
			held, err := holdsLock(ctx, lock, d.ID)
			if err != nil || !held {
				if ctx.Err() == nil {
					s.log.WarnContext(ctx, "SIEM export: export lock lost, stopping", "destination", d.ID, "error", err)
				}
				return
			}
			if snd == nil {
				snd, err = s.dial(ctx, d)
			}
			if err == nil {
				err = snd.send(ctx, batch)
			}
			if err == nil {
				err = snd.check()
			}
			if err != nil {
				if snd != nil {
					snd.close()
					snd = nil
				}
				if ctx.Err() != nil {
					return
				}
				fail(err)
				continue
			}
		}
		moved, err := s.advance(ctx, lock, d.ID, cursor, last, lastID, len(batch) > 0)
		if err != nil {
			if ctx.Err() == nil {
				s.log.ErrorContext(ctx, "SIEM export: storing the cursor failed", "destination", d.ID, "error", err)
			}
			return
		}
		if !moved {
			s.log.WarnContext(ctx, "SIEM export: cursor moved by another writer, stopping", "destination", d.ID)
			return
		}
		if failing {
			failing = false
			s.deliveryEvent(ctx, d, true, "")
		}
		backoff = min(time.Second, s.d.MaxBackoff)
	}
	return failing
}

func (s *Service) cursor(ctx context.Context, q lockQuerier, id string) (int64, error) {
	var c int64
	err := q.QueryRow(ctx, `SELECT last_seq FROM siem_cursors WHERE destination_id = $1`, id).Scan(&c)
	return c, err
}

// batch reads up to BatchSize events after cursor and renders those of the
// destination's classes. last is the highest sequence read, which the
// cursor moves to even when some events were filtered out.
func (s *Service) batch(ctx context.Context, d destination, cursor int64) (msgs [][]byte, last int64, lastID string, err error) {
	rows, err := s.d.Pool.Query(ctx, `SELECT seq, id::text, class, action, event FROM audit_events WHERE seq > $1 ORDER BY seq LIMIT $2`,
		cursor, s.d.BatchSize)
	if err != nil {
		return nil, cursor, "", err
	}
	defer rows.Close()
	last = cursor
	for rows.Next() {
		var seq int64
		var id, class, action, event string
		if err := rows.Scan(&seq, &id, &class, &action, &event); err != nil {
			return nil, cursor, "", err
		}
		last, lastID = seq, id
		// Signed checkpoints go to every destination whatever its class
		// filter, so each SIEM can prove the chain (section 8.4, ADR-0037
		// item 14).
		checkpoint := class == audit.ClassSystem && action == "checkpoint"
		if len(d.Classes) > 0 && !slices.Contains(d.Classes, class) && !checkpoint {
			continue
		}
		ev, err := audit.DecodeEvent([]byte(event))
		if err != nil {
			return nil, cursor, "", fmt.Errorf("event %s: %w", id, err)
		}
		m, err := Message(ev, d.Format, s.host, s.d.Version, defaultFacility)
		if err != nil {
			return nil, cursor, "", fmt.Errorf("event %s: %w", id, err)
		}
		msgs = append(msgs, m)
	}
	return msgs, last, lastID, rows.Err()
}

// advance moves the cursor from prev to last, only if it still is at prev
// (compare-and-set); moved reports whether it did.
func (s *Service) advance(ctx context.Context, q lockQuerier, id string, prev, last int64, lastID string, sent bool) (moved bool, err error) {
	sql := `UPDATE siem_cursors SET last_seq = $3, last_event_id = $4, last_error = NULL, updated_at = $5`
	if sent {
		sql += `, last_sent_at = $5`
	}
	tag, err := q.Exec(ctx, sql+` WHERE destination_id = $1 AND last_seq = $2`, id, prev, last, lastID, s.now())
	return err == nil && tag.RowsAffected() == 1, err
}

func (s *Service) recordError(ctx context.Context, d destination, err error, first bool) {
	msg := err.Error()
	if len(msg) > 500 {
		msg = string(truncateUTF8([]byte(msg), 500))
	}
	_, _ = s.d.Pool.Exec(ctx, `UPDATE siem_cursors SET last_error = $2, last_error_at = $3, updated_at = $3 WHERE destination_id = $1`,
		d.ID, msg, s.now())
	if first {
		s.log.WarnContext(ctx, "SIEM delivery failing", "destination", d.ID, "error", msg)
		s.deliveryEvent(ctx, d, false, msg)
	}
}

// deliveryEvent writes system.siem_delivery when delivery to a destination
// starts failing and when it recovers.
func (s *Service) deliveryEvent(ctx context.Context, d destination, ok bool, errText string) {
	outcome, details := audit.OutcomeSuccess, map[string]any{"state": "delivering"}
	if !ok {
		outcome, details = audit.OutcomeFailure, map[string]any{"state": "failing", "error": errText}
	}
	ev := audit.Event{
		ID: audit.NewEventID(), Time: s.now(), Class: audit.ClassSystem, Action: "siem_delivery", Outcome: outcome,
		Actor:     audit.Actor{Type: "system", ID: "siem-exporter"},
		Target:    &audit.Target{Type: "siem_destination", ID: d.ID, Name: d.Name},
		Component: audit.ComponentControlPlane, Details: details,
	}
	rec, err := ev.Record()
	if err == nil {
		err = s.d.Audit.Append(ctx, []*commonv1.AuditRecord{rec})
	}
	if err != nil && ctx.Err() == nil {
		s.log.ErrorContext(ctx, "SIEM export: delivery event failed", "destination", d.ID, "error", err)
	}
}

func (s *Service) updateBacklog(ctx context.Context, id string, cursor int64) {
	head, err := s.head(ctx, s.d.Pool)
	if err == nil {
		s.backlog.WithLabelValues(id).Set(float64(max(head-cursor, 0)))
	}
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
