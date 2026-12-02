package tunnelframe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"google.golang.org/protobuf/proto"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

//reqtrace:ignore
func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := &tunnelv1.ControlMessage{Message: &tunnelv1.ControlMessage_Ping{Ping: &tunnelv1.Ping{Nonce: 7}}}
	if err := Write(&buf, in, MaxControlFrame); err != nil {
		t.Fatal(err)
	}
	if n := binary.BigEndian.Uint32(buf.Bytes()); int(n) != buf.Len()-4 {
		t.Fatalf("length prefix %d, body %d", n, buf.Len()-4)
	}
	out := &tunnelv1.ControlMessage{}
	if err := Read(&buf, out, MaxControlFrame); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(in, out) {
		t.Fatalf("got %v, want %v", out, in)
	}
	if err := Read(&buf, out, MaxControlFrame); !errors.Is(err, io.EOF) {
		t.Fatalf("empty stream: %v, want io.EOF", err)
	}
}

//reqtrace:ignore
func TestRejectsBadLengths(t *testing.T) {
	if err := Read(bytes.NewReader([]byte{0, 0, 0, 0}), &tunnelv1.ControlMessage{}, MaxControlFrame); !errors.Is(err, ErrEmptyFrame) {
		t.Errorf("zero length: %v", err)
	}
	big := []byte{0, 1, 0, 1} // 65537 > 64 KiB; no body follows, so the body must not be read
	if err := Read(bytes.NewReader(big), &tunnelv1.StreamOpen{}, MaxStreamHeaderFrame); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("oversized: %v", err)
	}
	if err := Read(bytes.NewReader([]byte{0, 0, 0, 5, 1}), &tunnelv1.StreamOpen{}, MaxStreamHeaderFrame); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated: %v", err)
	}
	if err := Write(io.Discard, &tunnelv1.ControlMessage{}, MaxControlFrame); !errors.Is(err, ErrEmptyFrame) {
		t.Errorf("empty message: %v", err)
	}
	huge := &tunnelv1.StreamOpen{AccessGrant: string(make([]byte, MaxStreamHeaderFrame))}
	if err := Write(io.Discard, huge, MaxStreamHeaderFrame); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("oversized write: %v", err)
	}
}
