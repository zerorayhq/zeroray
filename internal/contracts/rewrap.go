package contracts

import "context"

// SealedRewrapper re-wraps one workstream's stored secrets under a new
// master key during master key rotation (FR-CRT-04, section 5.14, #131,
// ADR-0046). Each owner of envelope-sealed columns implements it for its own
// tables (WS1 application credentials, WS2 identity provider secrets and
// login state, WS9 recording data keys, WS11 certificates and ACME
// accounts). WS11's rotation job drives every registered rewrapper.
//
// A RowKey names one stored value: table, primary key and column, for
// example "applications/<uuid>/credentials". A row with two sealed columns
// has two RowKeys. RowKeys never contain secret material, sort in a stable
// order, and are the unit of every count below: Batch, Rewrapped, Failed
// and Remaining all count values, not table rows.
//
// One pass walks the owner's values in RowKey order with RewrapRequest.After
// as the cursor, starting at "" and continuing with RewrapResult.Next (both
// are RowKeys) until Next is "". Rules for each call:
//
//   - Batch-limited: it examines at most Batch values (Batch > 0) with a
//     RowKey after the cursor and keeps its transactions short, so reads and writes continue
//     during the rotation.
//   - Same plaintext and associated data: sealed values go through
//     envelope.Envelope.Reseal and wrapped data keys through
//     envelope.Envelope.RewrapDataKey, both with Target. Nothing is logged
//     or audited per value.
//   - Optimistic locking: a value is updated only if it is still the value
//     that was read (for example UPDATE ... WHERE id = $1 AND sealed = $2).
//     A concurrent edit wins and is checked again on the next pass.
//   - Idempotent: values already under Target are skipped, so passes can be
//     repeated or run on several replicas at once.
//   - Value failures do not stop the pass. Only these are value failures:
//     envelope.ErrDecrypt (tampered value or wrong associated data),
//     envelope.ErrUnknownKey (the value names a master key the provider does
//     not have) and a malformed envelope (envelope.KeyIDOf fails), each
//     matched with errors.Is or by KeyIDOf's error, never by error text. The
//     value is left as it is, its RowKey goes to Failed, and the call goes on
//     with the next value. The cursor moves past it, so one bad value never
//     blocks the ones behind it and a pass always ends.
//   - Every other error fails the whole call and is returned: database and
//     transaction errors, the context ending, envelope.ErrNotTargetKey (this
//     replica's provider has not switched to Target yet) and any other
//     provider or token error (envelope.ErrKeyProvider). The job retries the same request later;
//     nothing is skipped and nothing goes to Failed.
//
// The job ends a rotation when a complete pass reports Remaining equal to
// the number of RowKeys it reported in Failed over that pass (0 when all went
// well). It audits the failed row keys in the key_rotate finish event, and
// retiring the old key is refused while Remaining is above 0.
type SealedRewrapper interface {
	// Name identifies the rewrapper in logs and audit events, for example
	// "ws1/applications".
	Name() string
	RewrapSealed(ctx context.Context, req RewrapRequest) (RewrapResult, error)
}

// RewrapRequest is one batch of a re-wrap pass.
type RewrapRequest struct {
	// Target is the master key ID values are moved to: the new current key.
	Target string
	// After is the cursor: the RowKey of the last value the previous call of
	// this pass examined (its Next), or "" to start a pass.
	After string
	// Batch is the maximum number of values to examine (> 0).
	Batch int
}

// RewrapResult reports one batch of a re-wrap pass.
type RewrapResult struct {
	// Rewrapped counts the values this call moved to Target.
	Rewrapped int
	// Failed lists the RowKeys of the values this call could not open or
	// re-wrap (value failures only, see SealedRewrapper).
	Failed []string
	// Next is the cursor for the next call of this pass: the RowKey of the
	// last value this call examined, or "" when the pass has reached the end
	// of the owner's values.
	Next string
	// Remaining counts the owner's values not under Target when the call
	// returns, over all its tables, including failed values and values lost
	// to a concurrent edit.
	Remaining int
}
