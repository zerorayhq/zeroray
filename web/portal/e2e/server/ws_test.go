package server

// A minimal RFC 6455 WebSocket server for the fake IF-7 channel: text and
// close frames, ping answers, fragmented messages. It keeps the e2e server
// free of a WebSocket dependency.

import (
	"bufio"
	"crypto/sha1" //nolint:gosec // RFC 6455 handshake, not a security use
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type wsConn struct {
	conn   net.Conn
	r      *bufio.Reader
	mu     sync.Mutex
	closed bool
}

// wsUpgrade completes the handshake with the given subprotocol. It answers
// 400 itself when the request is not an upgrade offering the subprotocol.
func wsUpgrade(w http.ResponseWriter, r *http.Request, subprotocol string) (*wsConn, error) {
	offered := false
	for _, p := range strings.Split(r.Header.Get("Sec-WebSocket-Protocol"), ",") {
		offered = offered || strings.TrimSpace(p) == subprotocol
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" || !offered {
		http.Error(w, "bad upgrade", http.StatusBadRequest)
		return nil, errors.New("bad upgrade")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("no hijacker")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(key + wsGUID)) //nolint:gosec // RFC 6455
	_, err = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\n\r\n",
		base64.StdEncoding.EncodeToString(sum[:]), subprotocol)
	if err == nil {
		err = rw.Flush()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &wsConn{conn: conn, r: rw.Reader}, nil
}

func (c *wsConn) writeFrame(op byte, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	head := []byte{0x80 | op}
	switch n := len(payload); {
	case n < 126:
		head = append(head, byte(n))
	case n <= 0xffff:
		head = append(head, 126, byte(n>>8), byte(n))
	default:
		head = append(head, 127)
		head = binary.BigEndian.AppendUint64(head, uint64(n))
	}
	if _, err := c.conn.Write(append(head, payload...)); err != nil {
		return err
	}
	if op == 8 {
		c.closed = true
	}
	return nil
}

// WriteText sends one text message.
func (c *wsConn) WriteText(s string) error { return c.writeFrame(1, []byte(s)) }

// Close sends a close frame with the code and closes the connection.
func (c *wsConn) Close(code int, reason string) {
	payload := binary.BigEndian.AppendUint16(nil, uint16(code)) //nolint:gosec // close codes fit
	_ = c.writeFrame(8, append(payload, reason...))
	_ = c.conn.Close()
}

// ReadText returns the next text message. A close frame from the peer
// returns io.EOF with the peer's code.
func (c *wsConn) ReadText() (string, int, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(c.r, h[:]); err != nil {
			return "", 0, err
		}
		fin, op := h[0]&0x80 != 0, h[0]&0x0f
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.r, b[:]); err != nil {
				return "", 0, err
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.r, b[:]); err != nil {
				return "", 0, err
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if n > 1<<20 {
			return "", 0, errors.New("frame too large")
		}
		var mask [4]byte
		if h[1]&0x80 != 0 {
			if _, err := io.ReadFull(c.r, mask[:]); err != nil {
				return "", 0, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(c.r, payload); err != nil {
			return "", 0, err
		}
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
		switch op {
		case 8:
			code := 1005
			if len(payload) >= 2 {
				code = int(binary.BigEndian.Uint16(payload))
			}
			c.Close(code, "")
			return "", code, io.EOF
		case 9:
			_ = c.writeFrame(10, payload)
			continue
		case 10:
			continue
		case 0, 1:
			msg = append(msg, payload...)
			if fin {
				return string(msg), 0, nil
			}
		default:
			return "", 0, fmt.Errorf("unexpected opcode %d", op)
		}
	}
}
