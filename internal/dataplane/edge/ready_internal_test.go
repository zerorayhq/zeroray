package edge

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

// TestReadyConfigAfterLinkLoss covers observability.md section 2.2 (check
// config) and NFR-HA-02: a loaded snapshot keeps the replica ready for 5
// minutes after it lost every edge link, then the check fails.
func TestReadyConfigAfterLinkLoss(t *testing.T) {
	e := &Edge{links: NewLinks(slog.New(slog.NewTextHandler(io.Discard, nil)))}
	if err := e.Ready(context.Background()); err == nil {
		t.Fatal("ready without a configuration")
	}
	e.store.cur.Store(&Config{})
	if err := e.Ready(context.Background()); err != nil {
		t.Fatalf("not ready with a configuration and a fresh link loss: %v", err)
	}
	e.links.mu.Lock()
	e.links.downSince = time.Now().Add(-configStaleAfter - time.Second)
	e.links.mu.Unlock()
	if err := e.Ready(context.Background()); err == nil {
		t.Fatal("still ready 5 minutes after losing every edge link")
	}
}
