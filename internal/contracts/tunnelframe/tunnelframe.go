// Package tunnelframe implements the IF-3 frame format: a 4-byte big-endian
// length followed by that many bytes of a binary Protobuf message
// (api/proto/zeroray/tunnel/v1/README.md, section "Framing"). Both tunnel
// ends (WS5) and the tunnel fakes use it, so the size limits are enforced
// the same way everywhere.
package tunnelframe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"google.golang.org/protobuf/proto"
)

const (
	// ALPN is the TLS application protocol of the tunnel.
	ALPN = "zeroray-tunnel/1"
	// ProtocolVersion is the current IF-3 protocol version.
	ProtocolVersion = 1

	// MaxControlFrame is the largest frame on the control stream (4 MiB).
	MaxControlFrame = 4 << 20
	// MaxStreamHeaderFrame is the largest StreamOpen or StreamOpenResult
	// frame on a data stream (64 KiB).
	MaxStreamHeaderFrame = 64 << 10
)

var (
	// ErrEmptyFrame is returned for a frame of length 0, a protocol error.
	ErrEmptyFrame = errors.New("tunnelframe: frame length 0")
	// ErrFrameTooLarge is returned for a frame above the limit. The body is
	// not read, so the caller must close the stream or tunnel.
	ErrFrameTooLarge = errors.New("tunnelframe: frame exceeds the size limit")
)

// Write marshals m and writes it as one frame. It refuses messages that
// marshal to zero bytes or to more than limit bytes, because the receiver
// would treat them as protocol errors.
func Write(w io.Writer, m proto.Message, limit int) error {
	body, err := proto.Marshal(m)
	if err != nil {
		return fmt.Errorf("tunnelframe: marshal: %w", err)
	}
	if len(body) == 0 {
		return ErrEmptyFrame
	}
	if len(body) > limit {
		return fmt.Errorf("%w: %d bytes, limit %d", ErrFrameTooLarge, len(body), limit)
	}
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(body))) //nolint:gosec // len(body) <= limit, which fits in uint32
	copy(frame[4:], body)
	_, err = w.Write(frame)
	return err
}

// Read reads one frame into m. It returns io.EOF when the stream ends
// cleanly before a frame, ErrEmptyFrame or ErrFrameTooLarge (wrapped) for a
// bad length without reading the body, and io.ErrUnexpectedEOF for a
// truncated frame.
func Read(r io.Reader, m proto.Message, limit int) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return ErrEmptyFrame
	}
	if uint64(n) > uint64(limit) { //nolint:gosec // limit is a positive constant
		return fmt.Errorf("%w: %d bytes, limit %d", ErrFrameTooLarge, n, limit)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	if err := proto.Unmarshal(body, m); err != nil {
		return fmt.Errorf("tunnelframe: unmarshal: %w", err)
	}
	return nil
}
