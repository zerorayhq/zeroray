package edge

import (
	"context"
	"testing"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
)

// TestPEPContextChangedDropsSessionGrants covers section 7.5 and the
// GetSessionResponse.context_changed contract (auth.proto): when the
// control plane reports that the session's client context changed, the
// data plane drops the cached grants of the session for its other
// applications, with their streams, and authorizes the request again.
// Grants of other sessions stay.
func TestPEPContextChangedDropsSessionGrants(t *testing.T) {
	f := newDegradedFixture(t)
	rc := &edgev1.RequestContext{ClientIp: "198.51.100.1", UserAgent: "test"}
	g, err := f.authorize("alice-token", rc)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := g.e.dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stream.Close() }()

	// A cached grant of the same session for another application, and one
	// of another session for that application.
	add := func(token, app string) *grantEntry {
		e := &grantEntry{p: f.pep, key: entryKey{session: SessionKey(token), app: app}, token: token,
			inflight: make(chan struct{}, 1), streams: map[*trackedConn]struct{}{}, ready: true}
		e.transport = f.pep.newTransport(e)
		f.pep.mu.Lock()
		f.pep.entries[e.key] = e
		f.pep.mu.Unlock()
		return e
	}
	other := add("alice-token", "other-app")
	foreign := add("bob-token", "other-app")

	// Same context, no change reported: nothing is dropped.
	if _, err := f.authorize("alice-token", rc); err != nil {
		t.Fatal(err)
	}
	if other.closed || foreign.closed {
		t.Fatal("grants dropped without a context change")
	}

	f.contextChanged.Store(true)
	moved := &edgev1.RequestContext{ClientIp: "198.51.100.2", UserAgent: "test"}
	before := f.calls.Load()
	g2, err := f.authorize("alice-token", moved)
	if err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() == before {
		t.Fatal("the changed context was served without a decision")
	}
	if !other.closed {
		t.Fatal("the session's grant for another application survived context_changed")
	}
	if foreign.closed {
		t.Fatal("another session's grant was dropped")
	}
	if g.e.streamCount() != 0 {
		t.Fatal("the stream opened under the old context is still open")
	}
	if err := f.dial(g2); err != nil {
		t.Fatalf("the re-authorized grant does not dial: %v", err)
	}
	f.pep.mu.Lock()
	_, kept := f.pep.entries[other.key]
	f.pep.mu.Unlock()
	if kept {
		t.Fatal("the dropped entry is still cached")
	}
}
