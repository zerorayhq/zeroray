package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// ExternalCheckpoint is a signed checkpoint as an external copy holds it:
// a SIEM that received the export (IF-8 key-value or CEF format) or a file
// of IF-8 JSON events. ThroughHash and EventCount are empty when the copy
// does not carry them (CEF truncates details).
type ExternalCheckpoint struct {
	ID          string `json:"id"`
	Hash        string `json:"hash"`
	ThroughHash string `json:"through_hash,omitempty"`
	EventCount  int64  `json:"event_count,omitempty"`
	// Time is the checkpoint's time as the copy holds it (zero when absent).
	Time time.Time `json:"time,omitempty"`
	// Line is the first input line that carried the checkpoint.
	Line int `json:"line"`
}

// AnchorMismatch is an external checkpoint that the stored chain does not
// match.
type AnchorMismatch struct {
	ID     string `json:"id"`
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// Reasons of AnchorMismatch.
const (
	AnchorMissing            = "missing"               // not in the checkpoint index and not before the pruned part
	AnchorEventMissing       = "event_missing"         // indexed, but its event is not in the chain
	AnchorHashMismatch       = "hash_mismatch"         // the index or the chain holds another hash
	AnchorThroughMismatch    = "through_hash_mismatch" // details.through_hash differs
	AnchorCountMismatch      = "event_count_mismatch"  // details.event_count differs
	AnchorEventHashMismatch  = "event_hash_mismatch"   // the stored event's hash differs from the index
	AnchorDuplicateDifferent = "duplicate_differs"     // the copy holds the same ID twice with different contents
	AnchorUnreadable         = "unreadable"            // a line that looks like a checkpoint but cannot be read
)

// AnchorReport is the result of VerifyAnchors.
type AnchorReport struct {
	// Valid is true when at least one checkpoint of the copy is still in
	// the stored chain unchanged, no checkpoint differs or is missing, no
	// checkpoint line was unreadable, and the stored chain verifies.
	Valid bool `json:"valid"`
	// Checked is the number of distinct checkpoints in the copy.
	Checked int `json:"checked"`
	// Anchored is the number of them found in the stored chain unchanged.
	Anchored int `json:"anchored"`
	// Pruned lists checkpoints of the copy older than the chain's pruning
	// base: retention removed them legitimately, so they prove nothing.
	Pruned     []string         `json:"pruned,omitempty"`
	Mismatches []AnchorMismatch `json:"mismatches,omitempty"`
	// NewestAnchored is the newest stored checkpoint that the copy holds.
	NewestAnchoredID   string     `json:"newest_anchored_id,omitempty"`
	NewestAnchoredTime *time.Time `json:"newest_anchored_time,omitempty"`
	// Unanchored is the number of stored checkpoints newer than
	// NewestAnchored: the part of the chain the copy cannot vouch for yet.
	Unanchored int64 `json:"unanchored"`
	// Chain is the result of verifying the whole stored chain.
	Chain adminapi.ChainVerification `json:"chain"`
}

var (
	kvPairRe  = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.]*)="((?:[^"\\]|\\.)*)"`)
	hexHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	kvUnesc   = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\r`, "\r", `\n`, "\n", `\t`, "\t")
	cefUnesc  = strings.NewReplacer(`\\`, `\`, `\=`, `=`, `\r`, "\r", `\n`, "\n")
)

// ParseExternalCheckpoints reads an external copy of the export, one event
// per line in any mix of the IF-8 key-value format, CEF (with or without
// the syslog header a SIEM keeps) and IF-8 JSON, and returns the distinct
// system.checkpoint events in it in input order. Other events and lines it
// cannot read are skipped. The same checkpoint twice (delivery is at least
// once) counts once; twice with different hashes is reported as a
// mismatch.
func ParseExternalCheckpoints(r io.Reader) ([]ExternalCheckpoint, []AnchorMismatch, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var (
		out  []ExternalCheckpoint
		bad  []AnchorMismatch
		seen = map[string]int{}
		line int
	)
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		cp, ok := parseCheckpointLine(text)
		if !ok {
			if looksLikeCheckpoint(text) {
				bad = append(bad, AnchorMismatch{Line: line, Reason: AnchorUnreadable})
			}
			continue
		}
		cp.Line = line
		cp.ID = strings.ToLower(cp.ID)
		if i, dup := seen[cp.ID]; dup {
			o := out[i]
			if o.Hash != cp.Hash || (o.ThroughHash != "" && cp.ThroughHash != "" && o.ThroughHash != cp.ThroughHash) ||
				(o.EventCount != 0 && cp.EventCount != 0 && o.EventCount != cp.EventCount) {
				bad = append(bad, AnchorMismatch{ID: cp.ID, Line: line, Reason: AnchorDuplicateDifferent})
			}
			continue
		}
		seen[cp.ID] = len(out)
		out = append(out, cp)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("audit: read external checkpoints: %w", err)
	}
	return out, bad, nil
}

// looksLikeCheckpoint reports whether a line names a checkpoint in one of
// the formats, so that a copy whose checkpoints cannot be read never
// passes silently.
func looksLikeCheckpoint(l string) bool {
	return strings.Contains(l, "system.checkpoint") || strings.Contains(l, `action="checkpoint"`) ||
		strings.Contains(l, "act=checkpoint") || strings.Contains(l, `"action":"checkpoint"`)
}

func parseCheckpointLine(l string) (ExternalCheckpoint, bool) {
	switch {
	case l == "":
		return ExternalCheckpoint{}, false
	case strings.HasPrefix(l, "{"):
		return parseJSONCheckpoint(l)
	case strings.Contains(l, "CEF:"):
		return parseCEFCheckpoint(l[strings.Index(l, "CEF:"):])
	default:
		return parseKVCheckpoint(l)
	}
}

func parseJSONCheckpoint(l string) (ExternalCheckpoint, bool) {
	var ev map[string]any
	if decodeNumbers(l, &ev) != nil || !isCheckpoint(ev) {
		return ExternalCheckpoint{}, false
	}
	id, _ := ev["id"].(string)
	hash, _ := ev["hash"].(string)
	cp := ExternalCheckpoint{ID: id, Hash: hash}
	if ts, ok := ev["time"].(string); ok {
		cp.Time, _ = time.Parse(time.RFC3339Nano, ts)
	}
	if d, ok := ev["details"].(map[string]any); ok {
		detailsFrom(&cp, d)
	}
	return cp, validExternal(cp)
}

func parseKVCheckpoint(l string) (ExternalCheckpoint, bool) {
	// Later pairs win: the IF-8 fields follow anything a syslog header or
	// a SIEM put in front of the message.
	f := map[string]string{}
	for _, m := range kvPairRe.FindAllStringSubmatch(l, -1) {
		f[m[1]] = kvUnesc.Replace(m[2])
	}
	if f["class"] != ClassSystem || f["action"] != "checkpoint" {
		return ExternalCheckpoint{}, false
	}
	cp := ExternalCheckpoint{ID: f["id"], Hash: f["hash"]}
	cp.Time, _ = time.Parse(time.RFC3339Nano, f["time"])
	detailsInto(&cp, f["details"])
	return cp, validExternal(cp)
}

func parseCEFCheckpoint(l string) (ExternalCheckpoint, bool) {
	// CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|Extension
	parts := splitCEFHeader(l)
	if len(parts) != 8 {
		return ExternalCheckpoint{}, false
	}
	f := cefExtension(parts[7])
	if f["cat"] != ClassSystem || f["act"] != "checkpoint" {
		return ExternalCheckpoint{}, false
	}
	cp := ExternalCheckpoint{ID: f["externalId"], Hash: f["flexString1"]}
	if ms, err := strconv.ParseInt(f["rt"], 10, 64); err == nil {
		cp.Time = time.UnixMilli(ms).UTC()
	}
	detailsInto(&cp, f["msg"])
	return cp, validExternal(cp)
}

// splitCEFHeader splits the seven header fields (with \| and \\ escapes)
// from the extension.
func splitCEFHeader(l string) []string {
	var parts []string
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case len(parts) < 7 && c == '\\' && i+1 < len(l):
			i++
			b.WriteByte(l[i])
		case len(parts) < 7 && c == '|':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	return append(parts, b.String())
}

// cefExtension parses key=value pairs of a CEF extension, where a value
// runs until the next unescaped " key=".
func cefExtension(ext string) map[string]string {
	f := map[string]string{}
	key, start := "", -1
	flush := func(end int) {
		if key != "" {
			f[key] = cefUnesc.Replace(strings.TrimRight(ext[start:end], " "))
		}
	}
	for i := 0; i < len(ext); i++ {
		if ext[i] == '\\' {
			i++
			continue
		}
		if ext[i] != '=' {
			continue
		}
		// The key is the word before '='.
		j := i
		for j > 0 && isCEFKeyByte(ext[j-1]) {
			j--
		}
		if j == i || (j > 0 && ext[j-1] != ' ') {
			continue
		}
		flush(j)
		key, start = ext[j:i], i+1
	}
	flush(len(ext))
	return f
}

func isCEFKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// detailsInto reads through_hash and event_count from the JCS string of
// details when it is complete (not truncated).
func detailsInto(cp *ExternalCheckpoint, details string) {
	var d map[string]any
	if details == "" || decodeNumbers(details, &d) != nil {
		return
	}
	detailsFrom(cp, d)
}

func detailsFrom(cp *ExternalCheckpoint, d map[string]any) {
	if v, ok := d["through_hash"].(string); ok {
		cp.ThroughHash = v
	}
	if v, ok := d["event_count"].(json.Number); ok {
		cp.EventCount, _ = strconv.ParseInt(v.String(), 10, 64)
	}
}

func decodeNumbers(s string, v any) error {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	return dec.Decode(v)
}

func validExternal(cp ExternalCheckpoint) bool {
	return cp.ID != "" && hexHashRe.MatchString(cp.Hash)
}

// VerifyAnchors compares the external checkpoints with the stored chain
// (issue #279, ADR-0081) in one read-only snapshot. Every checkpoint of the
// copy must either be in the checkpoint index with the same hash and
// covered position and with its event still in the chain carrying that
// hash, or, when the store no longer holds it, lie before both the pruning
// checkpoint that chain verification accepted and every anchored
// checkpoint of the copy (retention removed it; listed in Pruned). Legitimate pruning removes index rows together with their
// events, so an index row without its event is reported as tampering. The
// whole stored chain is verified first, which checks every stored
// checkpoint's signature and recomputes every hash. Because a checkpoint's
// hash covers its signature and the chain position it vouches for, a match
// proves that the stored chain up to the newest anchored checkpoint is the
// one the copy saw. mismatches from ParseExternalCheckpoints are carried
// into the report.
func (s *Store) VerifyAnchors(ctx context.Context, ext []ExternalCheckpoint, mismatches []AnchorMismatch) (AnchorReport, error) {
	rep := AnchorReport{Checked: len(ext), Mismatches: append([]AnchorMismatch(nil), mismatches...)}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return rep, fmt.Errorf("audit: verify anchors: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	// Chain first: its pruning checkpoint (the signed event the first
	// stored event links to) is the only trustworthy pruning base.
	if rep.Chain, _, err = s.verifyTx(ctx, tx, nil, nil); err != nil {
		return rep, err
	}
	var base *anchorPos
	if cp := rep.Chain.Checkpoint; cp != nil && cp.SignatureValid {
		var n int64
		err := tx.QueryRow(ctx, `SELECT c.event_count FROM audit_checkpoints c JOIN audit_events e ON e.id = c.event_id AND e.seq = c.event_seq
			WHERE c.event_id::text = $1`, cp.Id.String()).Scan(&n)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return rep, fmt.Errorf("audit: verify anchors: pruning base: %w", err)
		}
		if err == nil {
			base = &anchorPos{count: n, time: cp.Time}
		}
	}

	var (
		newestSeq = int64(-1)
		oldest    *anchorPos // oldest anchored checkpoint of the copy
		absent    []ExternalCheckpoint
	)
	for _, cp := range ext {
		var (
			hash, through string
			count, seq    int64
			at            time.Time
			eventHash     *string
			event         *string
		)
		err := tx.QueryRow(ctx, `
SELECT c.hash, c.through_hash, c.event_count, c.event_seq, c.time, e.hash, e.event
FROM audit_checkpoints c LEFT JOIN audit_events e ON e.seq = c.event_seq AND e.id = c.event_id
WHERE c.event_id::text = $1`, cp.ID).Scan(&hash, &through, &count, &seq, &at, &eventHash, &event)
		if errors.Is(err, pgx.ErrNoRows) {
			absent = append(absent, cp)
			continue
		}
		if err != nil {
			return rep, fmt.Errorf("audit: verify anchors: %w", err)
		}
		reason := ""
		switch {
		case hash != cp.Hash:
			reason = AnchorHashMismatch
		case eventHash == nil:
			reason = AnchorEventMissing
		case *eventHash != hash:
			reason = AnchorEventHashMismatch
		case cp.ThroughHash != "" && cp.ThroughHash != through:
			reason = AnchorThroughMismatch
		case cp.EventCount != 0 && cp.EventCount != count:
			reason = AnchorCountMismatch
		}
		if reason != "" {
			rep.Mismatches = append(rep.Mismatches, AnchorMismatch{ID: cp.ID, Line: cp.Line, Reason: reason})
			continue
		}
		// Position and time come from the signed event, whose hash the copy
		// vouches for, not from the index row.
		f, ok := signedCheckpoint(*event)
		if !ok {
			rep.Mismatches = append(rep.Mismatches, AnchorMismatch{ID: cp.ID, Line: cp.Line, Reason: AnchorEventHashMismatch})
			continue
		}
		rep.Anchored++
		if oldest == nil || f.count < oldest.count {
			oldest = &f
		}
		if seq > newestSeq {
			newestSeq, rep.NewestAnchoredID = seq, cp.ID
			t := at.UTC()
			rep.NewestAnchoredTime = &t
		}
	}
	// Retention removes only the oldest part of the chain: a checkpoint the
	// store no longer holds counts as pruned only when it lies before the
	// verified pruning base and before every checkpoint of the copy that is
	// still anchored. Anything else is missing.
	for _, cp := range absent {
		if base != nil && oldest != nil && cp.before(*base) && cp.before(*oldest) {
			rep.Pruned = append(rep.Pruned, cp.ID)
			continue
		}
		rep.Mismatches = append(rep.Mismatches, AnchorMismatch{ID: cp.ID, Line: cp.Line, Reason: AnchorMissing})
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_checkpoints WHERE event_seq > $1`, newestSeq).Scan(&rep.Unanchored); err != nil {
		return rep, fmt.Errorf("audit: verify anchors: %w", err)
	}
	sort.SliceStable(rep.Mismatches, func(i, j int) bool { return rep.Mismatches[i].Line < rep.Mismatches[j].Line })
	rep.Valid = rep.Anchored > 0 && len(rep.Mismatches) == 0 && rep.Chain.Valid
	return rep, nil
}

// signedCheckpoint reads the covered event count and the time of a stored
// checkpoint event.
func signedCheckpoint(event string) (anchorPos, bool) {
	ev, err := decodeObject([]byte(event))
	if err != nil {
		return anchorPos{}, false
	}
	f, ok := parseCheckpoint(ev)
	if !ok {
		return anchorPos{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, f.time)
	if err != nil {
		return anchorPos{}, false
	}
	return anchorPos{count: f.count, time: at}, true
}

// anchorPos is a chain position of a checkpoint: the events it covers and
// its signed time.
type anchorPos struct {
	count int64
	time  time.Time
}

// before reports whether an external checkpoint lies strictly before p, by
// its covered event count when the copy carries it, else by its time. A
// checkpoint with neither is never before anything (fail closed).
func (cp ExternalCheckpoint) before(p anchorPos) bool {
	switch {
	case cp.EventCount != 0:
		return cp.EventCount < p.count
	case !cp.Time.IsZero():
		return cp.Time.Before(p.time)
	}
	return false
}
