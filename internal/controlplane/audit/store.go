package audit

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/platform/telemetry"
)

// ChainLockKey is the pg_advisory_xact_lock key that serializes appends, so
// the chain has one total order across control plane replicas ("opalaudt"
// in ASCII).
const ChainLockKey int64 = 0x6f70616c61756474

// Store is the audit store: the AuditSink every control plane component
// appends to and the Admin API audit handlers (IF-1) on top of the
// audit_events table.
type Store struct {
	pool     *pgxpool.Pool
	log      *slog.Logger
	appended prometheus.Counter
	rejected prometheus.Counter

	// Group commit metrics (#409); never nil, no-ops when not configured.
	groupEvents    prometheus.Observer
	groupQueueWait prometheus.Observer
	groupCommit    prometheus.Observer

	signer             contracts.CheckpointSigner
	trustAnchors       func(context.Context) (*x509.CertPool, error)
	checkpointInterval time.Duration
	verifyInterval     time.Duration
	pruneInterval      time.Duration
	retention          int
	settings           contracts.SettingsReader
	now                func() time.Time

	// pruneStep, when set (tests only), runs before each audit_prune call
	// of Prune.
	pruneStep func(ctx context.Context, checkpointID string)

	// verified is where the periodic verification job stopped (job.go).
	verifiedMu sync.Mutex
	verified   *chainState

	// group is the group commit of Append (groupcommit.go).
	group groupCommit
	// insertStep, when set (tests only), runs before each group commit
	// transaction with the number of events it writes.
	insertStep func(events int)
}

var (
	_ contracts.AuditSink           = (*Store)(nil)
	_ contracts.AuditEventsHandlers = (*Store)(nil)
)

// Options configures a Store.
type Options struct {
	// Logger receives rejected events (ID and violations, never content).
	Logger *slog.Logger
	// AuditEvents is zeroray_controlplane_audit_events_total{outcome}
	// from WS10's metric set (metrics.ControlPlane.AuditEvents, ADR-0030),
	// which owns its registration. When nil, the store creates the counter
	// itself and registers it with Metrics.
	AuditEvents *prometheus.CounterVec
	// Metrics registers the store's own counter when AuditEvents is nil
	// (tests and hosts without the WS10 metric set). Nil registers nothing.
	Metrics prometheus.Registerer
	// GroupEvents, GroupQueueWait and GroupCommit observe the group commit
	// of Append (#409): events per group transaction, the seconds a
	// caller's batch waited in the queue until its group started, and the
	// seconds of a group transaction (acquiring the connection, the chain
	// lock, the inserts and the commit). They come from WS10's metric set
	// (metrics.ControlPlane.AuditGroup*); nil observes nothing.
	GroupEvents    prometheus.Observer
	GroupQueueWait prometheus.Observer
	GroupCommit    prometheus.Observer

	// Signer signs checkpoints (ADR-0009). Without it WriteCheckpoint
	// returns ErrNoSigner and Run writes no checkpoints.
	Signer contracts.CheckpointSigner
	// TrustAnchors returns the component CA roots that checkpoint
	// signatures are verified against (api/spec/audit-cef-mapping.md
	// section 2.1), for example pki.Service.ComponentCAPool. Without it
	// every checkpoint fails verification with reason checkpoint_signature.
	TrustAnchors func(context.Context) (*x509.CertPool, error)
	// CheckpointInterval is how often Run writes a checkpoint (default
	// DefaultCheckpointInterval).
	CheckpointInterval time.Duration
	// VerifyInterval is how often Run verifies the events appended since
	// its last run (default DefaultVerifyInterval).
	VerifyInterval time.Duration
	// Settings gives audit.retention_days (WS1); optional.
	Settings contracts.SettingsReader
	// RetentionDays is the retention without Settings (default
	// DefaultRetentionDays, at least MinRetentionDays).
	RetentionDays int
	// PruneInterval is how often Run prunes expired events (default
	// DefaultPruneInterval).
	PruneInterval time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// New returns a Store on a pool whose role has INSERT and SELECT on
// audit_events (migration 0002).
func New(pool *pgxpool.Pool, opts Options) (*Store, error) {
	if pool == nil {
		return nil, errors.New("audit: no database pool")
	}
	if _, err := eventSchema(); err != nil {
		return nil, fmt.Errorf("audit: IF-8 schema: %w", err)
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	total := opts.AuditEvents
	if total == nil {
		total = prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: telemetry.Name("controlplane", "audit_events", "total"),
			Help: "Audit events appended (success) or rejected as invalid (failure).",
		}, []string{"outcome"})
	}
	if opts.AuditEvents == nil && opts.Metrics != nil {
		if err := opts.Metrics.Register(total); err != nil {
			return nil, fmt.Errorf("audit: register metrics: %w", err)
		}
	}
	st := &Store{
		pool:               pool,
		log:                log,
		appended:           total.WithLabelValues(OutcomeSuccess),
		rejected:           total.WithLabelValues(OutcomeFailure),
		groupEvents:        observerOrNop(opts.GroupEvents),
		groupQueueWait:     observerOrNop(opts.GroupQueueWait),
		groupCommit:        observerOrNop(opts.GroupCommit),
		signer:             opts.Signer,
		trustAnchors:       opts.TrustAnchors,
		checkpointInterval: opts.CheckpointInterval,
		verifyInterval:     opts.VerifyInterval,
		pruneInterval:      opts.PruneInterval,
		retention:          opts.RetentionDays,
		settings:           opts.Settings,
		now:                opts.Now,
	}
	if st.pruneInterval <= 0 {
		st.pruneInterval = DefaultPruneInterval
	}
	if st.checkpointInterval <= 0 {
		st.checkpointInterval = DefaultCheckpointInterval
	}
	if st.verifyInterval <= 0 {
		st.verifyInterval = DefaultVerifyInterval
	}
	if st.now == nil {
		st.now = time.Now
	}
	return st, nil
}

type nopObserver struct{}

func (nopObserver) Observe(float64) {}

func observerOrNop(o prometheus.Observer) prometheus.Observer {
	if o == nil {
		return nopObserver{}
	}
	return o
}

// RejectedError reports the records of an Append batch that were not
// stored because they do not conform to IF-8. Every other record of the
// batch is durable when Append returns it, so a caller must not retry the
// batch because of this error: the rejected records would be rejected
// again, and the stored ones are already acknowledged.
type RejectedError struct {
	Rejected []Rejection
}

// Rejection is one rejected record.
type Rejection struct {
	// EventID is the record's event_id as sent, shortened for logging.
	EventID string
	Err     *ValidationError
}

func (e *RejectedError) Error() string {
	ids := make([]string, len(e.Rejected))
	for i, r := range e.Rejected {
		ids[i] = r.EventID
	}
	return fmt.Sprintf("audit: %d event(s) rejected as invalid IF-8: %s", len(e.Rejected), strings.Join(ids, ", "))
}

// pending is a validated event waiting for its place in the chain.
type pending struct {
	id string
	ev map[string]any
}

// Append implements contracts.AuditSink. It validates every record against
// IF-8, drops events whose ID is already stored (at-least-once delivery),
// links the rest into the hash chain in batch order and returns after they
// are committed. Invalid records are counted, logged and reported in a
// *RejectedError; they never block the valid records of the same batch.
// system.checkpoint events are rejected too: only WriteCheckpoint writes
// them, so no emitter can place a checkpoint in the chain (ADR-0033).
func (s *Store) Append(ctx context.Context, records []*commonv1.AuditRecord) error {
	return s.appendRecords(ctx, records, false)
}

// AppendWith is Append, and also runs the statements queued in writes in
// the transaction that stores the records, before them, so that a change
// and its audit event commit together with one commit (ADR-0089 decision
// 5): the policy engine records an issued grant this way. The statements
// run only when every record is valid; a RejectedError means that neither
// they nor any record ran. A statement that fails with a data or integrity
// error (SQLSTATE class 22 or 23) fails only this call (its group is then
// written batch by batch); any other database error fails the whole group.
// Either way nothing of the call is stored. Only the SQL and arguments of the queued queries are used.
// Statements must be short: they run under the chain lock.
func (s *Store) AppendWith(ctx context.Context, records []*commonv1.AuditRecord, writes *pgx.Batch) error {
	var w []write
	if writes != nil {
		for _, q := range writes.QueuedQueries {
			w = append(w, write{sql: q.SQL, args: q.Arguments})
		}
	}
	return s.appendIn(ctx, nil, records, false, w)
}

// write is a statement that a group transaction runs for its caller.
type write struct {
	sql  string
	args []any
}

// appendRecords is Append; allowCheckpoints lets tests store the IF-8
// example checkpoint as given.
func (s *Store) appendRecords(ctx context.Context, records []*commonv1.AuditRecord, allowCheckpoints bool) error {
	return s.appendIn(ctx, nil, records, allowCheckpoints, nil)
}

// AppendTx appends records like Append, but inside the caller's
// transaction: the events become durable, and visible, only when tx
// commits, and disappear with it on rollback. Use it to audit a change in
// the same transaction as the change without needing a second pool
// connection (FR-AUD-02). tx holds the chain lock from this call until it
// ends, which serializes every other append: keep the rest of tx short.
// The appended-events metric counts the events when they are inserted,
// also when tx is rolled back later.
func (s *Store) AppendTx(ctx context.Context, tx pgx.Tx, records []*commonv1.AuditRecord) error {
	if tx == nil {
		return errors.New("audit: AppendTx without a transaction")
	}
	return s.appendIn(ctx, tx, records, false, nil)
}

func (s *Store) appendIn(ctx context.Context, tx pgx.Tx, records []*commonv1.AuditRecord, allowCheckpoints bool, writes []write) error {
	var rejected []Rejection
	var batch []pending
	seen := map[string]bool{}
	for _, r := range records {
		ev, err := parseRecord(r)
		if err == nil && !allowCheckpoints && isCheckpoint(ev) {
			err = invalid("/action: checkpoints are written only by the audit store")
		}
		if err != nil {
			var ve *ValidationError
			if !errors.As(err, &ve) {
				return err
			}
			rejected = append(rejected, Rejection{EventID: truncate(r.GetEventId(), 64), Err: ve})
			continue
		}
		id := ev["id"].(string) // validated by the schema
		if seen[id] {
			continue
		}
		seen[id] = true
		batch = append(batch, pending{id: id, ev: ev})
	}
	if len(writes) > 0 && len(rejected) > 0 {
		// The caller's change must not commit without its audit events.
		for _, r := range rejected {
			s.rejected.Inc()
			s.log.WarnContext(ctx, "audit event rejected", "event_id", r.EventID, "violations", r.Err.Violations)
		}
		return &RejectedError{Rejected: rejected}
	}
	if len(batch) > 0 || len(writes) > 0 {
		var n int
		var err error
		if tx != nil {
			n, err = insertTx(ctx, tx, batch)
			if err == nil {
				s.appended.Add(float64(n))
			}
		} else {
			// The group commit counts the events it writes.
			err = s.commitGrouped(ctx, batch, writes)
		}
		if err != nil {
			// Nothing stored, except a batch abandoned while its group
			// was committing; the caller retries and duplicates are
			// skipped.
			return err
		}
	}
	// Counted only once the batch is settled, so a retried batch does not
	// count its rejections twice.
	for _, r := range rejected {
		s.rejected.Inc()
		s.log.WarnContext(ctx, "audit event rejected", "event_id", r.EventID, "violations", r.Err.Violations)
	}
	if len(rejected) > 0 {
		return &RejectedError{Rejected: rejected}
	}
	return nil
}

func parseRecord(r *commonv1.AuditRecord) (map[string]any, error) {
	if r == nil {
		return nil, invalid("nil record")
	}
	ev, err := parseEmitted(r.GetEventJson())
	if err != nil {
		return nil, err
	}
	if ev["id"] != r.GetEventId() {
		return nil, invalid("/id: differs from the record's event_id")
	}
	return ev, nil
}

// insert runs writes and appends the batch under the chain lock in one
// transaction and returns how many events were new. It takes two database
// round trips (ADR-0089 decision 5): one pipeline opens the transaction,
// takes the lock, runs the writes and reads the stored IDs and the chain
// head; a second inserts the new events in chain order and commits.
func (s *Store) insert(ctx context.Context, batch []pending, writes []write) (n int, err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return 0, fmt.Errorf("audit: begin: %w", err)
	}
	defer conn.Release()
	open := false
	defer func() {
		if open {
			// Also ends a transaction left by a failed COMMIT pipeline.
			if _, rerr := conn.Exec(context.Background(), "ROLLBACK"); rerr != nil {
				_ = conn.Conn().Close(context.Background())
			}
		}
	}()
	ids := make([]string, len(batch))
	for i, p := range batch {
		ids[i] = p.id
	}
	b := &pgx.Batch{}
	b.Queue("BEGIN")
	b.Queue("SELECT pg_advisory_xact_lock($1)", ChainLockKey)
	for _, w := range writes {
		b.Queue(w.sql, w.args...)
	}
	b.Queue("SELECT id::text FROM audit_events WHERE id = ANY($1::uuid[])", ids)
	b.Queue("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1")
	open = true
	br := conn.SendBatch(ctx, b)
	stored, prev, err := readHead(br, len(writes))
	if cerr := br.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("audit: chain lock: %w", cerr)
	}
	if err != nil {
		return 0, err
	}

	out := newColumns(len(batch))
	for _, p := range batch {
		if stored[p.id] {
			continue
		}
		row, hash, err := chainRow(p.ev, prev)
		if err != nil {
			return 0, &chainError{err: err}
		}
		out.add(row)
		prev = hash
	}
	b = &pgx.Batch{}
	if out.n > 0 {
		b.Queue(insertUnnestSQL, out.args()...)
	}
	b.Queue("COMMIT")
	br = conn.SendBatch(ctx, b)
	if out.n > 0 {
		if _, err := br.Exec(); err != nil {
			_ = br.Close()
			return 0, fmt.Errorf("audit: insert: %w", err)
		}
	}
	if _, err := br.Exec(); err != nil {
		_ = br.Close()
		return 0, fmt.Errorf("audit: commit: %w", err)
	}
	if err := br.Close(); err != nil {
		return 0, fmt.Errorf("audit: commit: %w", err)
	}
	open = false
	return out.n, nil
}

// readHead reads the results of insert's first pipeline: the lock, the
// writes, the stored IDs and the chain head.
func readHead(br pgx.BatchResults, writes int) (map[string]bool, string, error) {
	if _, err := br.Exec(); err != nil {
		return nil, "", fmt.Errorf("audit: begin: %w", err)
	}
	if _, err := br.Exec(); err != nil {
		return nil, "", fmt.Errorf("audit: chain lock: %w", err)
	}
	for range writes {
		if _, err := br.Exec(); err != nil {
			err = fmt.Errorf("audit: caller statement: %w", err)
			if callerError(err) {
				// The caller's statement failed, not the database: it
				// fails only that caller's batch.
				return nil, "", &chainError{err: err}
			}
			// A deadlock, cancellation, read-only database or lost
			// connection would fail every caller alike: the group fails
			// without the per-caller retry.
			return nil, "", err
		}
	}
	stored := map[string]bool{}
	rows, err := br.Query()
	if err != nil {
		return nil, "", fmt.Errorf("audit: read stored IDs: %w", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, "", fmt.Errorf("audit: read stored IDs: %w", err)
		}
		stored[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("audit: read stored IDs: %w", err)
	}
	prev := ZeroHash
	if err := br.QueryRow().Scan(&prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, "", fmt.Errorf("audit: read chain head: %w", err)
	}
	return stored, prev, nil
}

// callerError reports whether err is a fault of a caller's own statement:
// SQLSTATE class 22 (data exception) or 23 (integrity constraint
// violation). Only such an error fails just its caller (ADR-0089 decision
// 5); any other database error fails the whole group.
func callerError(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	return strings.HasPrefix(pgErr.Code, "22") || strings.HasPrefix(pgErr.Code, "23")
}

// insertUnnestSQL inserts the rows of columns in array order, which is the
// chain order: seq is assigned in the order of the sorted SELECT.
var insertUnnestSQL = `INSERT INTO audit_events (` + strings.Join(insertColumns, ", ") + `)
	SELECT id, time, class, action, outcome, actor_type, actor_id, target_type, target_id, session_id, request_id, component, prev_hash, hash, event
	FROM unnest($1::uuid[], $2::timestamptz[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[],
		$10::uuid[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[])
		WITH ORDINALITY AS r(id, time, class, action, outcome, actor_type, actor_id, target_type, target_id, session_id, request_id,
		component, prev_hash, hash, event, ord)
	ORDER BY ord`

// columns holds insert rows as one array per column of insertColumns.
type columns struct {
	n    int
	cols [][]any
}

func newColumns(capacity int) *columns {
	c := &columns{cols: make([][]any, len(insertColumns))}
	for i := range c.cols {
		c.cols[i] = make([]any, 0, capacity)
	}
	return c
}

func (c *columns) add(row []any) {
	for i, v := range row {
		c.cols[i] = append(c.cols[i], v)
	}
	c.n++
}

func (c *columns) args() []any {
	out := make([]any, len(c.cols))
	for i, col := range c.cols {
		out[i] = col
	}
	return out
}

// insertTx chains and inserts the batch in tx under the chain lock, which
// tx holds until it ends.
func insertTx(ctx context.Context, tx pgx.Tx, batch []pending) (int, error) {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", ChainLockKey); err != nil {
		return 0, fmt.Errorf("audit: chain lock: %w", err)
	}
	ids := make([]string, len(batch))
	for i, p := range batch {
		ids[i] = p.id
	}
	stored := map[string]bool{}
	rows, err := tx.Query(ctx, "SELECT id::text FROM audit_events WHERE id = ANY($1::uuid[])", ids)
	if err != nil {
		return 0, fmt.Errorf("audit: read stored IDs: %w", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, fmt.Errorf("audit: read stored IDs: %w", err)
		}
		stored[id] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("audit: read stored IDs: %w", err)
	}

	prev := ZeroHash
	err = tx.QueryRow(ctx, "SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("audit: read chain head: %w", err)
	}

	var out [][]any
	for _, p := range batch {
		if stored[p.id] {
			continue
		}
		row, hash, err := chainRow(p.ev, prev)
		if err != nil {
			return 0, &chainError{err: err}
		}
		out = append(out, row)
		prev = hash
	}
	if len(out) == 0 {
		return 0, nil
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"audit_events"}, insertColumns, pgx.CopyFromRows(out)); err != nil {
		return 0, fmt.Errorf("audit: insert: %w", err)
	}
	return len(out), nil
}

var insertColumns = []string{
	"id", "time", "class", "action", "outcome", "actor_type", "actor_id", "target_type", "target_id",
	"session_id", "request_id", "component", "prev_hash", "hash", "event",
}

// chainRow links a validated event to prev and returns its row and hash.
func chainRow(ev map[string]any, prev string) ([]any, string, error) {
	ev["prev_hash"] = prev
	hash, err := chainHash(ev)
	if err != nil {
		return nil, "", fmt.Errorf("audit: hash: %w", err)
	}
	ev["hash"] = hash
	canon, err := canonicalJSON(ev)
	if err != nil {
		return nil, "", fmt.Errorf("audit: canonical JSON: %w", err)
	}
	t, err := time.Parse(time.RFC3339Nano, ev["time"].(string))
	if err != nil {
		return nil, "", fmt.Errorf("audit: time: %w", err)
	}
	actor := ev["actor"].(map[string]any)
	var targetType, targetID *string
	if tg, ok := ev["target"].(map[string]any); ok {
		tt, ti := tg["type"].(string), tg["id"].(string)
		targetType, targetID = &tt, &ti
	}
	return []any{
		ev["id"], t, ev["class"], ev["action"], ev["outcome"], actor["type"], actor["id"], targetType, targetID,
		optString(ev, "session_id"), optString(ev, "request_id"), ev["component"], prev, hash, string(canon),
	}, hash, nil
}

func optString(ev map[string]any, k string) *string {
	if v, ok := ev[k].(string); ok {
		return &v
	}
	return nil
}
