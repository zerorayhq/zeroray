package edge

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/zerorayhq/zeroray/internal/platform/mtls"
)

// TestPickSkipsFailedNewestLink covers section 8.4 and IF-2 README rule 4
// with #128: a newest link to a replica that is in TransientFailure (for
// example half-open) is skipped in favour of the replica's older link,
// so a single-replica control plane keeps answering.
func TestPickSkipsFailedNewestLink(t *testing.T) {
	cp := mtls.ID{Role: mtls.RoleControlPlane, Name: "cp-0"}
	idle, err := grpc.NewClient("passthrough:///unused", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idle.Close() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	failed, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = failed.Close() })
	failed.Connect()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for st := failed.GetState(); st != connectivity.TransientFailure; st = failed.GetState() {
		if !failed.WaitForStateChange(ctx, st) {
			t.Fatalf("connection never failed: %v", st)
		}
	}

	l := NewLinks(slog.New(slog.NewTextHandler(io.Discard, nil)))
	older := &link{id: 1, peer: cp, cc: idle}
	newer := &link{id: 2, peer: cp, cc: failed}
	l.links = []*link{older, newer}
	for range 3 {
		if got := l.pick(); got != older {
			t.Fatalf("picked link %d, want the older usable link", got.id)
		}
	}
	// With no usable link to the replica, the newest one is still picked.
	l.links = []*link{newer}
	if got := l.pick(); got != newer {
		t.Fatal("no link picked")
	}
}
