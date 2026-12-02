package edge

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// PROXY protocol (HAProxy PROXY protocol versions 1 and 2) on the public
// listener (section 5.4, #55): a TCP load balancer that does not preserve
// the client source address prepends a header with it. The header is read
// only from peers in the trusted prefixes and is required from them; from
// any other peer it is never parsed, so a client cannot forge its address.

// proxyV2Signature starts every version 2 header.
var proxyV2Signature = []byte("\r\n\r\n\x00\r\nQUIT\n")

// proxyV1Max is the longest version 1 header including CRLF.
const proxyV1Max = 107

// proxyV2MaxLen bounds the address and TLV part of a version 2 header;
// a balancer that sends larger TLVs (vendor extensions) is refused, so
// turn those extensions off.
const proxyV2MaxLen = 1024

var errProxyHeader = errors.New("edge: invalid PROXY protocol header")

// ParseTrustedProxies parses the CIDR prefixes (or single addresses) of
// load balancers allowed to send a PROXY protocol header.
func ParseTrustedProxies(list []string) ([]netip.Prefix, error) {
	return parsePrefixes(list, "list only the proxies that add a PROXY header")
}

// parsePrefixes parses trusted proxy prefixes; hint ends the error for a
// prefix that covers every address.
func parsePrefixes(list []string, hint string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			if p.Bits() == 0 || (p.Addr().Is4In6() && p.Bits() <= 96) {
				// Trusting every address lets any client choose its own
				// client IP (section 8.3, FR-POL-02).
				return nil, fmt.Errorf("trusted proxy %q covers every address; %s", s, hint)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q is neither a CIDR prefix nor an address", s)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// trustedPeer reports whether addr is in one of the prefixes.
func trustedPeer(addr net.Addr, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	return inPrefixes(ap.Addr().Unmap(), trusted)
}

// proxiedConn is a connection whose client address came from a PROXY
// protocol header.
type proxiedConn struct {
	net.Conn
	remote net.Addr
}

func (c *proxiedConn) RemoteAddr() net.Addr { return c.remote }

// readProxyHeader reads a version 1 or 2 header from conn, byte-exact so
// nothing after it is consumed, and returns the connection with the client
// address it names. A LOCAL (health check) or UNKNOWN header keeps the
// peer address. The caller sets the read deadline.
func readProxyHeader(conn net.Conn) (net.Conn, error) {
	head := make([]byte, 6)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	var addr net.Addr
	var err error
	switch {
	case string(head) == "PROXY ":
		addr, err = readProxyV1(conn)
	case bytes.Equal(head, proxyV2Signature[:6]):
		addr, err = readProxyV2(conn)
	default:
		return nil, errProxyHeader
	}
	if err != nil {
		return nil, err
	}
	if addr == nil {
		return conn, nil
	}
	return &proxiedConn{Conn: conn, remote: addr}, nil
}

// readProxyV1 reads the rest of a version 1 header after "PROXY ".
func readProxyV1(r io.Reader) (net.Addr, error) {
	line := make([]byte, 0, proxyV1Max)
	b := make([]byte, 1)
	for {
		if len(line) >= proxyV1Max-6 {
			return nil, errProxyHeader
		}
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		line = append(line, b[0])
		if b[0] == '\n' {
			break
		}
	}
	s, ok := strings.CutSuffix(string(line), "\r\n")
	if !ok {
		return nil, errProxyHeader
	}
	f := strings.Split(s, " ")
	if f[0] == "UNKNOWN" {
		return nil, nil
	}
	if len(f) != 5 || (f[0] != "TCP4" && f[0] != "TCP6") {
		return nil, errProxyHeader
	}
	src, err := netip.ParseAddr(f[1])
	if err != nil || src.Zone() != "" || (f[0] == "TCP4") != src.Is4() {
		return nil, errProxyHeader
	}
	if _, err := netip.ParseAddr(f[2]); err != nil {
		return nil, errProxyHeader
	}
	port, err := strconv.ParseUint(f[3], 10, 16)
	if err != nil || (len(f[3]) > 1 && f[3][0] == '0') {
		return nil, errProxyHeader
	}
	if _, err := strconv.ParseUint(f[4], 10, 16); err != nil {
		return nil, errProxyHeader
	}
	// An IPv4-mapped TCP6 source is the IPv4 client, as in version 2, so
	// one client keeps one rate-limit bucket and context hash.
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src.Unmap(), uint16(port))), nil
}

// readProxyV2 reads the rest of a version 2 header after the first six
// signature bytes.
func readProxyV2(r io.Reader) (net.Addr, error) {
	hdr := make([]byte, 10)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if !bytes.Equal(hdr[:6], proxyV2Signature[6:]) {
		return nil, errProxyHeader
	}
	verCmd, fam := hdr[6], hdr[7]
	n := int(binary.BigEndian.Uint16(hdr[8:10]))
	if verCmd>>4 != 2 || n > proxyV2MaxLen {
		return nil, errProxyHeader
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	switch verCmd & 0x0f {
	case 0: // LOCAL: the balancer's own connection, keep the peer address.
		return nil, nil
	case 1: // PROXY
	default:
		return nil, errProxyHeader
	}
	switch fam {
	case 0x11: // TCP over IPv4
		if n < 12 {
			return nil, errProxyHeader
		}
		src := netip.AddrFrom4([4]byte(body[0:4]))
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[8:10]))), nil
	case 0x21: // TCP over IPv6
		if n < 36 {
			return nil, errProxyHeader
		}
		src := netip.AddrFrom16([16]byte(body[0:16])).Unmap()
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[32:34]))), nil
	default:
		// UNSPEC, UDP or UNIX: no usable client address.
		return nil, nil
	}
}
