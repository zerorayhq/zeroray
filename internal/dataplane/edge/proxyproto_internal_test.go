package edge

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
)

// proxyV2 builds a version 2 header.
func proxyV2(cmd, fam byte, body []byte) []byte {
	b := append([]byte{}, proxyV2Signature...)
	b = append(b, 0x20|cmd, fam, 0, 0)
	binary.BigEndian.PutUint16(b[14:16], uint16(len(body)))
	return append(b, body...)
}

func v2TCP4(src string, port uint16) []byte {
	a := netip.MustParseAddr(src).As4()
	body := append(a[:], 10, 0, 0, 1)
	body = binary.BigEndian.AppendUint16(body, port)
	body = binary.BigEndian.AppendUint16(body, 443)
	return proxyV2(1, 0x11, body)
}

// pipeConn serves header+rest from a reader as a net.Conn.
type readConn struct {
	net.Conn
	r io.Reader
}

func (c readConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c readConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 9), Port: 40000}
}

// TestReadProxyHeader covers #55 (section 5.4, PROXY protocol v1 and v2):
// the client address is taken from valid headers, LOCAL and UNKNOWN keep
// the peer address, malformed headers are refused, and no byte after the
// header is consumed.
func TestReadProxyHeader(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::7").As16()
	v6body := append(v6[:], make([]byte, 16)...)
	v6body = binary.BigEndian.AppendUint16(v6body, 5555)
	v6body = binary.BigEndian.AppendUint16(v6body, 443)
	cases := []struct {
		name string
		in   []byte
		want string // "" keeps the peer address, "err" refuses
	}{
		{"v1 tcp4", []byte("PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\n"), "203.0.113.7:51234"},
		{"v1 tcp6", []byte("PROXY TCP6 2001:db8::7 2001:db8::1 5555 443\r\n"), "[2001:db8::7]:5555"},
		{"v1 tcp6 mapped", []byte("PROXY TCP6 ::ffff:198.51.100.7 ::ffff:192.0.2.1 5555 443\r\n"), "198.51.100.7:5555"},
		{"v1 unknown", []byte("PROXY UNKNOWN\r\n"), "10.0.0.9:40000"},
		{"v1 family mismatch", []byte("PROXY TCP4 2001:db8::7 10.0.0.1 1 443\r\n"), "err"},
		{"v1 no crlf", []byte("PROXY TCP4 203.0.113.7 10.0.0.1 1 443\n"), "err"},
		{"v1 too long", append([]byte("PROXY "), bytes.Repeat([]byte("1"), 120)...), "err"},
		{"v1 bad port", []byte("PROXY TCP4 203.0.113.7 10.0.0.1 99999 443\r\n"), "err"},
		{"v2 tcp4", v2TCP4("198.51.100.4", 4242), "198.51.100.4:4242"},
		{"v2 tcp6", proxyV2(1, 0x21, v6body), "[2001:db8::7]:5555"},
		{"v2 tcp4 with tlv", proxyV2(1, 0x11, append(v2TCP4("198.51.100.4", 1)[16:], 0x04, 0, 1, 0xff)), "198.51.100.4:1"},
		{"v2 local", proxyV2(0, 0x00, nil), "10.0.0.9:40000"},
		{"v2 unix", proxyV2(1, 0x31, make([]byte, 216)), "10.0.0.9:40000"},
		{"v2 short body", proxyV2(1, 0x11, make([]byte, 4)), "err"},
		{"v2 bad version", append(append([]byte{}, proxyV2Signature...), 0x11, 0x11, 0, 0), "err"},
		{"v2 bad command", proxyV2(5, 0x11, make([]byte, 12)), "err"},
		{"tls client hello", []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00}, "err"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rest := []byte("\x16\x03\x01rest")
			conn := readConn{r: bytes.NewReader(append(append([]byte{}, tc.in...), rest...))}
			got, err := readProxyHeader(conn)
			if tc.want == "err" {
				if err == nil {
					t.Fatalf("accepted, remote %v", got.RemoteAddr())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.RemoteAddr().String() != tc.want {
				t.Fatalf("remote %v, want %s", got.RemoteAddr(), tc.want)
			}
			left, _ := io.ReadAll(got)
			if !bytes.Equal(left, rest) {
				t.Fatalf("bytes after the header: %q, want %q", left, rest)
			}
		})
	}
}

// TestTrustedProxies covers #55 and FR-POL-02: configuration parsing and
// matching, including IPv4-mapped peers; prefixes that cover every
// address are refused.
func TestTrustedProxies(t *testing.T) {
	ps, err := ParseTrustedProxies([]string{"10.0.0.0/8", " 192.0.2.1 ", "", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"10.1.2.3:1": true, "192.0.2.1:443": true, "192.0.2.2:443": false, "[::ffff:10.0.0.1]:5": true,
		"[2001:db8::5]:1": true, "[2001:db9::5]:1": false,
	} {
		ap := netip.MustParseAddrPort(addr)
		if got := trustedPeer(net.TCPAddrFromAddrPort(ap), ps); got != want {
			t.Errorf("trustedPeer(%s) = %v, want %v", addr, got, want)
		}
	}
	if trustedPeer(&net.TCPAddr{IP: net.IPv4(10, 0, 0, 1)}, nil) {
		t.Error("no prefixes must trust nobody")
	}
	if _, err := ParseTrustedProxies([]string{"not-an-address"}); err == nil {
		t.Error("invalid prefix accepted")
	}
	for _, all := range []string{"0.0.0.0/0", "::/0", "::ffff:0:0/96"} {
		if _, err := ParseTrustedProxies([]string{all}); err == nil {
			t.Errorf("%s accepted: every client could choose its address", all)
		}
	}
}

// TestForwardedProxies covers #173 and FR-POL-02: configuration parsing
// refuses prefixes that cover every address.
func TestForwardedProxies(t *testing.T) {
	if ps, err := ParseForwardedProxies([]string{"10.42.0.0/16", "192.0.2.1"}); err != nil || len(ps) != 2 {
		t.Fatalf("valid prefixes: %v %v", ps, err)
	}
	for _, all := range []string{"0.0.0.0/0", "::/0"} {
		if _, err := ParseForwardedProxies([]string{all}); err == nil {
			t.Errorf("%s accepted: every client could choose its address", all)
		}
	}
}
