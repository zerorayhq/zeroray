package audit

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

type fixedSettings struct{ days *int }

func (f fixedSettings) GetSettings(context.Context) (adminapi.Settings, error) {
	var s adminapi.Settings
	s.Audit.RetentionDays = f.days
	return s, nil
}

// age moves the storage time of the events up to and including seq back
// by days, as if they had been stored that long ago.
func (d *testDB) age(t *testing.T, throughSeq int64, days int) {
	t.Helper()
	d.ownerExec(t, "UPDATE audit_events SET stored_at = stored_at - make_interval(days => "+itoa(days)+") WHERE seq <= "+itoa64(throughSeq))
}

func itoa(n int) string     { return itoa64(int64(n)) }
func itoa64(n int64) string { b, _ := json.Marshal(n); return string(b) }

func (d *testDB) seqOf(t *testing.T, id string) int64 {
	t.Helper()
	var seq int64
	if err := d.app.QueryRow(t.Context(), "SELECT seq FROM audit_events WHERE id = $1", id).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	return seq
}

func (d *testDB) count(t *testing.T) int {
	t.Helper()
	var n int
	if err := d.app.QueryRow(t.Context(), "SELECT count(*) FROM audit_events").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRetention(t *testing.T) {
	c := startCluster(t)
	signed := func(o *Options) {
		o.Signer = newVectorSigner(t)
		o.Now = func() time.Time { return signerTime }
	}

	// FR-AUD-03, section 5.10: events older than the retention are pruned up
	// to a signed checkpoint; the remaining chain verifies from that
	// checkpoint; the run is audited and covered by a new checkpoint.
	t.Run("prunes to a signed checkpoint", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 5)
		checkpoint(t, d)
		appendDenies(t, d, 3)
		// The incremental verification position is now inside the part
		// that will be pruned.
		if res, err := d.store.VerifyIncremental(t.Context()); err != nil || !res.Valid {
			t.Fatalf("verify before: %+v %v", res, err)
		}
		cpB := checkpoint(t, d)
		recent := appendDenies(t, d, 2)
		d.age(t, d.seqOf(t, cpB), 500)

		res, err := d.store.Prune(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if res.Deleted != 9 || res.Checkpoint != cpB || res.RetentionDays != DefaultRetentionDays {
			t.Fatalf("prune: %+v", res)
		}
		// Remaining: checkpoint B, 2 recent, system.prune, a new checkpoint.
		if n := d.count(t); n != 5 {
			t.Fatalf("%d events remain, want 5", n)
		}
		v := d.verify(t)
		if !v.Valid || v.Checkpoint == nil || v.Checkpoint.Id.String() != cpB || !v.Checkpoint.SignatureValid {
			t.Fatalf("verify after prune: %+v", v)
		}
		if res, err := d.store.VerifyIncremental(t.Context()); err != nil || !res.Valid {
			t.Fatalf("incremental verify across the pruned position: %+v %v", res, err)
		}
		var pruneEv map[string]any
		for _, raw := range d.storedEvents(t) {
			ev, _ := decodeObject([]byte(raw))
			if ev["class"] == ClassSystem && ev["action"] == "prune" {
				pruneEv = ev
			}
		}
		if pruneEv == nil {
			t.Fatal("no system.prune event")
		}
		det := pruneEv["details"].(map[string]any)
		if det["checkpoint_id"] != cpB || det["deleted_events"] != json.Number("9") || det["retention_days"] != json.Number("400") {
			t.Fatalf("prune details %v", det)
		}
		var head string
		if err := d.app.QueryRow(t.Context(), "SELECT action FROM audit_events ORDER BY seq DESC LIMIT 1").Scan(&head); err != nil {
			t.Fatal(err)
		}
		if head != "checkpoint" {
			t.Fatalf("head is %s, want the checkpoint after pruning", head)
		}
		for _, r := range recent {
			d.storedEvent(t, r.GetEventId())
		}
		// A second run has nothing to do.
		if res, err := d.store.Prune(t.Context()); err != nil || res.Deleted != 0 {
			t.Fatalf("second prune: %+v %v", res, err)
		}
	})

	// Section 5.10: events within the retention stay; the retention comes
	// from the settings and cannot go below the minimum.
	t.Run("keeps events within retention", func(t *testing.T) {
		days := 1000
		d := c.newDBWith(t, func(o *Options) {
			signed(o)
			o.Settings = fixedSettings{days: &days}
		})
		appendDenies(t, d, 3)
		cp := checkpoint(t, d)
		appendDenies(t, d, 1)
		d.age(t, d.seqOf(t, cp), 500)
		res, err := d.store.Prune(t.Context())
		if err != nil || res.Deleted != 0 || res.RetentionDays != 1000 {
			t.Fatalf("prune: %+v %v", res, err)
		}
		days = 1
		if got := d.store.retentionDays(t.Context()); got != MinRetentionDays {
			t.Fatalf("retention %d, want the minimum %d", got, MinRetentionDays)
		}
	})

	// FR-AUD-03: the runtime role cannot delete events directly, nor
	// through audit_prune() inside the 30-day minimum or with a
	// non-checkpoint.
	t.Run("database enforces the bounds", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		recs := appendDenies(t, d, 3)
		cp := checkpoint(t, d)
		_, err := d.app.Exec(t.Context(), "SELECT audit_prune($1)", cp)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("recent checkpoint: got %v, want insufficient_privilege", err)
		}
		if _, err := d.app.Exec(t.Context(), "SELECT audit_prune($1)", recs[0].GetEventId()); err == nil {
			t.Fatal("pruned with a non-checkpoint")
		}
		if _, err := d.app.Exec(t.Context(), "DELETE FROM audit_events"); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("direct delete: got %v", err)
		}
		if _, err := d.app.Exec(t.Context(), "SELECT set_config('zeroray.audit_prune', 'on', false)"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.app.Exec(t.Context(), "DELETE FROM audit_events"); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("direct delete with the flag: got %v", err)
		}
		// stored_at is set by the database, not the caller.
		if _, err := d.app.Exec(t.Context(), "UPDATE audit_events SET stored_at = now() - interval '900 days'"); err == nil {
			t.Fatal("runtime role changed stored_at")
		}
		if n := d.count(t); n != 4 {
			t.Fatalf("%d events, want 4", n)
		}
	})

	// FR-AUD-03: nothing is pruned while the chain does not verify, so
	// pruning never destroys the evidence of tampering.
	t.Run("broken chain is not pruned", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 3)
		cp := checkpoint(t, d)
		appendDenies(t, d, 1)
		d.age(t, d.seqOf(t, cp), 500)
		d.ownerExec(t, "UPDATE audit_events SET event = replace(event, 'policy_denied', 'policy_allowed') WHERE seq = 2")
		if _, err := d.store.Prune(t.Context()); !errors.Is(err, ErrChainBroken) {
			t.Fatalf("got %v, want ErrChainBroken", err)
		}
		if n := d.count(t); n != 5 {
			t.Fatalf("%d events, want 5", n)
		}
	})
}

// pruneErr calls audit_prune as the runtime role and returns the
// SQLSTATE and message of its error (empty on success).
func pruneErr(t *testing.T, d *testDB, id string) (code, msg string) {
	t.Helper()
	_, err := d.app.Exec(t.Context(), "SELECT audit_prune($1)", id)
	if err == nil {
		return "", ""
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("audit_prune: %v", err)
	}
	return pgErr.Code, pgErr.Message
}

// wantRefused checks that audit_prune fails with code and a message that
// contains part, so that each test hits exactly the guard it names, and
// that no event was deleted.
func wantRefused(t *testing.T, d *testDB, id, code, part string) {
	t.Helper()
	before := d.count(t)
	gotCode, msg := pruneErr(t, d, id)
	if gotCode != code || !strings.Contains(msg, part) {
		t.Fatalf("audit_prune: %s %q, want %s %q", gotCode, msg, code, part)
	}
	if n := d.count(t); n != before {
		t.Fatalf("%d events left, want %d", n, before)
	}
}

// ownerUnguarded runs statements as the migration role with the
// append-only triggers of both tables disabled.
func (d *testDB) ownerUnguarded(t *testing.T, stmts ...string) {
	t.Helper()
	all := []string{"ALTER TABLE audit_events DISABLE TRIGGER USER", "ALTER TABLE audit_checkpoints DISABLE TRIGGER USER"}
	all = append(all, stmts...)
	all = append(all, "ALTER TABLE audit_events ENABLE TRIGGER USER", "ALTER TABLE audit_checkpoints ENABLE TRIGGER USER")
	d.ownerExec(t, all...)
}

const insertEventColumns = `id, time, class, action, outcome, actor_type, actor_id, component, prev_hash, hash, event`

// TestRetentionGuards_FR_AUD_03 covers the checks of audit_prune() and
// Store.Prune one by one (ADR-0040 items 1, 2, 4 and 6). Each refusal test
// asserts the guard's own message, so removing any single guard fails its
// test even where a later guard would also refuse.
func TestRetentionGuards_FR_AUD_03(t *testing.T) {
	c := startCluster(t)
	signed := func(o *Options) {
		o.Signer = newVectorSigner(t)
		o.Now = func() time.Time { return signerTime }
	}
	// setup returns a database with 3 events, an aged checkpoint and one
	// more event.
	setup := func(t *testing.T) (*testDB, string) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 3)
		cp := checkpoint(t, d)
		appendDenies(t, d, 1)
		d.age(t, d.seqOf(t, cp), 500)
		return d, cp
	}

	// The temporary-table attack: the runtime role shadows both tables
	// with forged rows.
	t.Run("temporary tables cannot shadow the chain", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 8)
		conn, err := d.app.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Release()
		forged := "0193a6f0-0000-7000-8000-0000000fffff"
		for _, q := range []string{
			`CREATE TEMP TABLE audit_events (LIKE public.audit_events)`,
			`CREATE TEMP TABLE audit_checkpoints (LIKE public.audit_checkpoints)`,
			`INSERT INTO pg_temp.audit_checkpoints (event_id, event_seq, time, through_event_id, through_seq, through_hash, event_count, hash)
				VALUES ('` + forged + `', 1000000, now(), '` + forged + `', 999999, repeat('a', 64), 1, repeat('b', 64))`,
			`INSERT INTO pg_temp.audit_events (seq, ` + insertEventColumns + `, stored_at)
				VALUES (1000000, '` + forged + `', now(), 'system', 'checkpoint', 'success', 'system', 'x', 'controlplane',
				repeat('a', 64), repeat('b', 64), '{"details":{"through_event_id":"` + forged + `","through_hash":"` + strings.Repeat("a", 64) + `","event_count":1}}',
				now() - interval '900 days')`,
		} {
			if _, err := conn.Exec(t.Context(), q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		if _, err := conn.Exec(t.Context(), "SELECT audit_prune($1)", forged); err == nil {
			t.Fatal("audit_prune accepted a forged temporary checkpoint")
		}
		if n := d.count(t); n != 8 {
			t.Fatalf("%d of 8 events left", n)
		}
	})

	// Two independent defences against shadowing, each checked on its own:
	// pg_temp is searched last, and no table reference is unqualified.
	t.Run("function pins search_path and qualifies every table", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		var config []string
		var src string
		if err := d.app.QueryRow(t.Context(), `SELECT proconfig, prosrc FROM pg_proc WHERE proname = 'audit_prune'`).Scan(&config, &src); err != nil {
			t.Fatal(err)
		}
		if len(config) != 1 || config[0] != "search_path=pg_catalog, public, pg_temp" {
			t.Fatalf("proconfig %v", config)
		}
		if m := regexp.MustCompile(`(?i)(FROM|JOIN|INTO|UPDATE|TABLE)\s+audit_\w+`).FindString(src); m != "" {
			t.Fatalf("unqualified table reference %q", m)
		}
	})

	// The root cause of a forged checkpoint far ahead of the chain: only
	// the identity sequence assigns seq, for every role.
	t.Run("caller cannot choose seq", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 3)
		_, err := d.app.Exec(t.Context(), `INSERT INTO audit_events (seq, `+insertEventColumns+`) OVERRIDING SYSTEM VALUE
			VALUES (1000000000000000, gen_random_uuid(), now(), 'system', 'checkpoint', 'success', 'system', 'x', 'controlplane',
			repeat('a', 64), repeat('b', 64), '{}')`)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("forged seq: %v", err)
		}
		if n := d.count(t); n != 3 {
			t.Fatalf("%d events, want 3", n)
		}
	})

	// On a fresh session currval is undefined; that is a mismatch too.
	t.Run("caller cannot choose seq on a fresh session", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 3)
		conn, err := pgx.ConnectConfig(t.Context(), d.app.Config().ConnConfig.Copy())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.Background()) }()
		_, err = conn.Exec(t.Context(), `INSERT INTO audit_events (seq, `+insertEventColumns+`) OVERRIDING SYSTEM VALUE
			VALUES (1000000000000000, gen_random_uuid(), now(), 'system', 'checkpoint', 'success', 'system', 'x', 'controlplane',
			repeat('a', 64), repeat('b', 64), '{}')`)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("forged seq on a fresh session: %v", err)
		}
		if n := d.count(t); n != 3 {
			t.Fatalf("%d events, want 3", n)
		}
	})

	// stored_at is taken per statement, so a transaction held open does
	// not backdate the rows it inserts later.
	t.Run("held-open transaction cannot backdate stored_at", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		tx, err := d.app.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := tx.Exec(t.Context(), "SELECT pg_sleep(1.2)"); err != nil {
			t.Fatal(err)
		}
		var lag float64
		if err := tx.QueryRow(t.Context(), `INSERT INTO audit_events (`+insertEventColumns+`)
			VALUES (gen_random_uuid(), now(), 'access', 'deny', 'success', 'user', 'u', 'dataplane', repeat('0', 64), repeat('1', 64), '{}')
			RETURNING extract(epoch FROM stored_at - now())`).Scan(&lag); err != nil {
			t.Fatal(err)
		}
		if lag < 1 {
			t.Fatalf("stored_at is %.2fs after the transaction start, want the statement time", lag)
		}
	})

	t.Run("checkpoint younger than 30 days", func(t *testing.T) {
		d, cp := setup(t)
		d.ownerUnguarded(t, "UPDATE audit_events SET stored_at = now() - interval '29 days' WHERE id = '"+cp+"'")
		wantRefused(t, d, cp, "42501", "is within the 30-day minimum retention")
	})

	// A checkpoint older than 30 days may still cover a young event if seq
	// order and storage order disagree.
	t.Run("covered event younger than 30 days", func(t *testing.T) {
		d, cp := setup(t)
		d.ownerUnguarded(t, "UPDATE audit_events SET stored_at = now() WHERE seq = (SELECT min(seq) FROM audit_events)")
		wantRefused(t, d, cp, "42501", "covers events within the 30-day minimum retention")
	})

	// An index row naming an event that is not a system.checkpoint, with
	// details that otherwise match.
	t.Run("index row must name a checkpoint event", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 3)
		var throughSeq int64
		var throughID, throughHash string
		if err := d.app.QueryRow(t.Context(), `SELECT seq, id::text, hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&throughSeq, &throughID, &throughHash); err != nil {
			t.Fatal(err)
		}
		ev := "0193a6f0-0000-7000-8000-00000000eeee"
		details := `{"details":{"through_event_id":"` + throughID + `","through_hash":"` + throughHash + `","event_count":3}}`
		d.ownerExec(t, `INSERT INTO audit_events (`+insertEventColumns+`) VALUES ('`+ev+`', now(), 'access', 'deny', 'success', 'system', 'x', 'controlplane', '`+throughHash+`', repeat('b', 64), '`+details+`')`)
		d.age(t, throughSeq+1, 500)
		if _, err := d.app.Exec(t.Context(), `INSERT INTO audit_checkpoints (event_id, event_seq, time, through_event_id, through_seq, through_hash, event_count, hash)
			VALUES ($1, $2, now(), $3, $4, $5, 3, repeat('b', 64))`, ev, throughSeq+1, throughID, throughSeq, throughHash); err != nil {
			t.Fatal(err)
		}
		wantRefused(t, d, ev, "22000", "is not in the chain")
	})

	for name, stmt := range map[string]string{
		"index hash not the event's": "UPDATE audit_checkpoints SET hash = repeat('c', 64)",
		"index seq not the event's":  "UPDATE audit_checkpoints SET event_seq = event_seq + 1",
	} {
		t.Run(name, func(t *testing.T) {
			d, cp := setup(t)
			d.ownerUnguarded(t, stmt)
			wantRefused(t, d, cp, "22000", "is not in the chain")
		})
	}

	// The index row disagrees with the signed details of its event. For
	// the through fields the through-row check would refuse too, with
	// another message.
	for name, stmt := range map[string]string{
		"details event_count":      "UPDATE audit_checkpoints SET event_count = event_count + 1",
		"details through_event_id": "UPDATE audit_checkpoints SET through_event_id = '0193a6f0-0000-7000-8000-00000000dddd'",
		"details through_hash":     "UPDATE audit_checkpoints SET through_hash = repeat('d', 64)",
	} {
		t.Run(name, func(t *testing.T) {
			d, cp := setup(t)
			d.ownerUnguarded(t, stmt)
			wantRefused(t, d, cp, "22000", "does not match its index row")
		})
	}

	// The stored through event differs from what the checkpoint recorded,
	// while the next event still links to the recorded hash.
	for name, col := range map[string]string{
		"through row hash": "hash = repeat('f', 64)",
		"through row id":   "id = '0193a6f0-0000-7000-8000-00000000cccc'",
	} {
		t.Run(name, func(t *testing.T) {
			d, cp := setup(t)
			d.ownerUnguarded(t, "UPDATE audit_events SET "+col+" WHERE seq = (SELECT through_seq FROM audit_checkpoints WHERE event_id = '"+cp+"')")
			wantRefused(t, d, cp, "22000", "does not match")
			if _, msg := pruneErr(t, d, cp); !strings.Contains(msg, "through event of checkpoint") {
				t.Fatalf("refused by another guard: %q", msg)
			}
		})
	}

	t.Run("chain after the checkpoint must link", func(t *testing.T) {
		d, cp := setup(t)
		d.ownerUnguarded(t, "UPDATE audit_events SET prev_hash = repeat('e', 64) WHERE seq = (SELECT min(seq) FROM audit_events WHERE seq > (SELECT through_seq FROM audit_checkpoints WHERE event_id = '"+cp+"'))")
		wantRefused(t, d, cp, "22000", "does not link to it")
	})

	// The index rows of every deleted event go too, including one whose
	// event is the through event itself (event_seq = through_seq).
	t.Run("deletes through the checkpoint and the covered index rows", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 2)
		cpA := checkpoint(t, d)
		appendDenies(t, d, 2)
		cpB := checkpoint(t, d)
		appendDenies(t, d, 1)
		d.age(t, d.seqOf(t, cpB), 500)
		// A forged index row on the through event of cpB, as the runtime
		// role can insert one.
		var tSeq int64
		var tID, tHash string
		if err := d.app.QueryRow(t.Context(), `SELECT through_seq, through_event_id::text, through_hash FROM audit_checkpoints WHERE event_id = $1`, cpB).Scan(&tSeq, &tID, &tHash); err != nil {
			t.Fatal(err)
		}
		if _, err := d.app.Exec(t.Context(), `INSERT INTO audit_checkpoints (event_id, event_seq, time, through_event_id, through_seq, through_hash, event_count, hash)
			SELECT id, seq, now(), $2, $3 - 1, prev_hash, 1, hash FROM audit_events WHERE seq = $1
			  AND NOT EXISTS (SELECT 1 FROM audit_checkpoints WHERE event_seq = $1)`, tSeq, tID, tSeq); err != nil {
			t.Fatal(err)
		}
		if code, msg := pruneErr(t, d, cpB); code != "" {
			t.Fatalf("prune: %s %s", code, msg)
		}
		var minSeq int64
		var idx []string
		if err := d.app.QueryRow(t.Context(), "SELECT min(seq) FROM audit_events").Scan(&minSeq); err != nil {
			t.Fatal(err)
		}
		rows, err := d.app.Query(t.Context(), "SELECT event_id::text FROM audit_checkpoints ORDER BY event_seq")
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			_ = rows.Scan(&s)
			idx = append(idx, s)
		}
		rows.Close()
		if minSeq != d.seqOf(t, cpB) || len(idx) != 1 || idx[0] != cpB || idx[0] == cpA {
			t.Fatalf("first remaining seq %d, index %v", minSeq, idx)
		}
	})

	t.Run("stored_at is the database clock", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		d.ownerExec(t, `INSERT INTO audit_events (`+insertEventColumns+`, stored_at)
			VALUES (gen_random_uuid(), now(), 'access', 'deny', 'success', 'user', 'u', 'dataplane', repeat('0', 64), repeat('1', 64), '{}', now() - interval '900 days')`)
		var secs float64
		if err := d.app.QueryRow(t.Context(), "SELECT extract(epoch FROM now() - stored_at) FROM audit_events").Scan(&secs); err != nil {
			t.Fatal(err)
		}
		if age := time.Duration(secs * float64(time.Second)); age > time.Minute {
			t.Fatalf("stored_at backdated by %v", age)
		}
	})

	// Section 5.10: the retention cutoff uses the database clock, the
	// clock of stored_at.
	t.Run("cutoff boundary", func(t *testing.T) {
		d, cp := setup(t)
		d.ownerUnguarded(t, "UPDATE audit_events SET stored_at = now() - interval '399 days' WHERE seq <= "+itoa64(d.seqOf(t, cp)))
		if res, err := d.store.Prune(t.Context()); err != nil || res.Deleted != 0 {
			t.Fatalf("399 days old: %+v %v", res, err)
		}
		d.ownerUnguarded(t, "UPDATE audit_events SET stored_at = now() - interval '401 days' WHERE seq <= "+itoa64(d.seqOf(t, cp)))
		if res, err := d.store.Prune(t.Context()); err != nil || res.Deleted != 3 {
			t.Fatalf("401 days old: %+v %v", res, err)
		}
	})

	// audit_prune is idempotent for a checkpoint that is still indexed and
	// reports P0002 for one whose index row a later prune removed.
	t.Run("repeated and superseded prune", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 2)
		cpA := checkpoint(t, d)
		appendDenies(t, d, 2)
		cpB := checkpoint(t, d)
		appendDenies(t, d, 1)
		d.age(t, d.seqOf(t, cpB), 500)
		if code, msg := pruneErr(t, d, cpB); code != "" {
			t.Fatalf("first prune: %s %s", code, msg)
		}
		if code, msg := pruneErr(t, d, cpB); code != "" {
			t.Fatalf("repeat prune: %s %s", code, msg)
		}
		if code, _ := pruneErr(t, d, cpA); code != "P0002" {
			t.Fatalf("superseded checkpoint: %q, want P0002", code)
		}
	})

	// ADR-0040 item 6: another replica prunes past this run's first
	// candidate between the candidate query and the call; the run skips it
	// with no error and writes no system.prune of its own.
	t.Run("checkpoint pruned by another replica", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 2)
		cpA := checkpoint(t, d)
		appendDenies(t, d, 2)
		cpB := checkpoint(t, d)
		appendDenies(t, d, 1)
		d.age(t, d.seqOf(t, cpB), 500)
		var steps []string
		d.store.pruneStep = func(_ context.Context, id string) {
			if len(steps) == 0 {
				if code, msg := pruneErr(t, d, cpB); code != "" {
					t.Errorf("other replica: %s %s", code, msg)
				}
			}
			steps = append(steps, id)
		}
		res, err := d.store.Prune(t.Context())
		if err != nil || res.Deleted != 0 {
			t.Fatalf("losing replica: %+v %v", res, err)
		}
		if len(steps) != 2 || steps[0] != cpA || steps[1] != cpB {
			t.Fatalf("steps %v, want [%s %s]", steps, cpA, cpB)
		}
		var prunes int
		if err := d.app.QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE class = 'system' AND action = 'prune'`).Scan(&prunes); err != nil {
			t.Fatal(err)
		}
		if prunes != 0 {
			t.Fatalf("%d system.prune events from the losing replica", prunes)
		}
	})

	// Pruning stops at the first checkpoint whose signature does not
	// verify, even when a later one does. The incremental verification
	// already passed the tampered checkpoint, so only Prune's own
	// signature check sees it.
	t.Run("pruning stops at an unverifiable checkpoint", func(t *testing.T) {
		d := c.newDBWith(t, signed)
		appendDenies(t, d, 2)
		cpA := checkpoint(t, d)
		appendDenies(t, d, 2)
		cpB := checkpoint(t, d)
		appendDenies(t, d, 1)
		d.age(t, d.seqOf(t, cpB), 500)
		if res, err := d.store.VerifyIncremental(t.Context()); err != nil || !res.Valid {
			t.Fatalf("verify: %+v %v", res, err)
		}
		d.ownerUnguarded(t, `UPDATE audit_events SET event = jsonb_set(event::jsonb, '{details,signature,value}', to_jsonb(repeat('A', 86)))::text WHERE id = '`+cpA+`'`)
		res, err := d.store.Prune(t.Context())
		if err != nil || res.Deleted != 0 {
			t.Fatalf("prune past an unverifiable checkpoint: %+v %v", res, err)
		}
		if n := d.count(t); n != 7 {
			t.Fatalf("%d events, want 7", n)
		}
	})

	// Without a signer pruning cannot write the signed checkpoint section
	// 5.10 requires, so nothing is pruned.
	t.Run("no signer, no pruning", func(t *testing.T) {
		d, _ := setup(t)
		unsigned, err := New(d.app, Options{TrustAnchors: vectorAnchors(t)})
		if err != nil {
			t.Fatal(err)
		}
		if res, err := unsigned.Prune(t.Context()); err != nil || res.Deleted != 0 {
			t.Fatalf("prune without signer: %+v %v", res, err)
		}
	})
}
