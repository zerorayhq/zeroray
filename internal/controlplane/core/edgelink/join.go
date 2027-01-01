package edgelink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	enrollapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/enroll"
	"github.com/zerorayhq/zeroray/internal/platform/problem"
)

// ALPNJoin is the application protocol of the data plane join connection
// (ADR-0003 decision 3).
const ALPNJoin = "zeroray-join/1"

// JoinPath is the IF-4 joinDataPlane endpoint the replica calls over the
// join connection.
const JoinPath = "/join/v1/join"

// Limits of the join connection. The peer is not authenticated when it
// sends the request, so the whole request is bounded in size and time.
const (
	JoinTimeout        = 30 * time.Second
	JoinRequestTimeout = 10 * time.Second
	maxJoinHeaderSize  = 8 << 10
	maxJoinBodySize    = 64 << 10
)

// Joiner admits a data plane replica with a join token and issues its
// certificate (WS11, pki.Service.Join). clientIP is the replica's address
// as dialed, for the per-IP rate limit and the audit event.
type Joiner interface {
	Join(ctx context.Context, req enrollapi.JoinRequest, clientIP string) (enrollapi.JoinResponse, error)
}

// errJoinServed reports that a dial reached a replica that had not joined
// and the replica joined; the Dialer redials at once.
var errJoinServed = errors.New("edgelink: join connection served")

// joinTLS returns cfg extended for the join connection: ALPNJoin is offered
// next to ALPN, and a peer that negotiates ALPNJoin is accepted with its
// temporary self-signed certificate. Such a peer can only send a join
// request, which its token authenticates; it never reaches the Edge API.
// The replica pins the control plane by its CA (ADR-0003 decision 3), so
// the client certificate chain must include the CA certificate.
func joinTLS(cfg *tls.Config) (*tls.Config, error) {
	if !cfg.InsecureSkipVerify || cfg.VerifyConnection == nil {
		return nil, errors.New("edgelink: join needs a TLS configuration that verifies peers in VerifyConnection, such as mtls.MutualClientConfig")
	}
	out := cfg.Clone()
	out.NextProtos = []string{ALPN, ALPNJoin}
	verify := cfg.VerifyConnection
	out.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.NegotiatedProtocol == ALPNJoin {
			return nil
		}
		return verify(cs)
	}
	return out, nil
}

// join serves the join connection tc, established with cfg and the
// control plane certificate presented (nil if unknown). A joining replica
// pins one component CA root and refuses a chain that does not chain to it
// with a TLS alert before it sends its request. During a root rotation the
// presented certificate may come from the other live root, so on such a
// refusal join redials addr once with each join certificate of another
// root, current first (ADR-0047 "Data plane join pin"). The attempts are
// bounded by the number of live roots; outside a rotation there is one
// root, so nothing is redialed.
func (d *Dialer) join(ctx context.Context, addr string, cfg *tls.Config, tc *tls.Conn, presented *tls.Certificate) error {
	err := serveJoin(ctx, tc, d.Join)
	if d.JoinCertificates == nil || !pinRefused(err) {
		if errors.Is(err, errJoinServed) {
			d.logJoinRoot(ctx, addr, presented)
		}
		return err
	}
	certs, cerr := d.JoinCertificates(ctx)
	if cerr != nil {
		return errors.Join(err, fmt.Errorf("edgelink: join certificates: %w", cerr))
	}
	tried := [][]byte{issuerRoot(presented)}
	for _, c := range certs {
		root := issuerRoot(c)
		if root == nil || containsDER(tried, root) {
			continue
		}
		tried = append(tried, root)
		err = d.joinWith(ctx, addr, cfg, c)
		if errors.Is(err, errJoinServed) {
			d.logJoinRoot(ctx, addr, c)
			return err
		}
		if !pinRefused(err) {
			return err
		}
	}
	return err
}

// redialError is a handshake failure of a join redial. It has no Unwrap
// on purpose: a remote alert in the handshake is not a pin refusal.
type redialError struct {
	addr string
	err  error
}

func (e *redialError) Error() string {
	return "edgelink: join redial handshake failed: " + e.addr + ": " + e.err.Error()
}

// joinWith dials addr offering only ALPNJoin and presenting cert, and
// serves the join connection. A replica that has joined meanwhile no
// longer offers ALPNJoin: a Go replica refuses the handshake with a
// no_application_protocol alert. That handshake failure is returned
// as a redialError, which pinRefused does not match, so join tries
// no further certificate and the next regular dial links the replica.
func (d *Dialer) joinWith(ctx context.Context, addr string, cfg *tls.Config, cert *tls.Certificate) error {
	dctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	jc := cfg.Clone()
	jc.NextProtos = []string{ALPNJoin}
	jc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	td := &tls.Dialer{NetDialer: &net.Dialer{KeepAlive: 15 * time.Second}, Config: jc}
	nc, err := td.DialContext(dctx, "tcp", addr)
	if err != nil {
		return &redialError{addr: addr, err: err}
	}
	tc := nc.(*tls.Conn)
	if p := tc.ConnectionState().NegotiatedProtocol; p != ALPNJoin {
		// Only a peer that ignores ALPN gets here; a Go replica refuses
		// the handshake instead (see above).
		_ = tc.Close()
		return fmt.Errorf("edgelink: %s negotiated ALPN %q on a join redial, want %q", addr, p, ALPNJoin)
	}
	return serveJoin(ctx, tc, d.Join)
}

// logJoinRoot logs at debug level which component CA root the replica at
// addr accepted on its join connection.
func (d *Dialer) logJoinRoot(ctx context.Context, addr string, c *tls.Certificate) {
	root := issuerRoot(c)
	if root == nil {
		return
	}
	sum := sha256.Sum256(root)
	d.logger().DebugContext(ctx, "data plane join accepted the control plane certificate of component CA root",
		"address", addr, "root_fingerprint", hex.EncodeToString(sum[:]))
}

// pinRefused reports whether a join connection, after a completed
// handshake, ended with a TLS alert from the replica before its request:
// the replica refused the control plane chain, which a pin of another root
// does (crypto/tls reports a received alert as a net.OpError with Op
// "remote error"). It relies on the TLS 1.3 minimum of the join connection
// (the replica's and mtls' MinVersion): in TLS 1.3 the client's handshake
// completes before the server has checked the client certificate, so the
// refusal arrives on the first read. Under TLS 1.2 it would fail the
// handshake instead, and the dial would never reach join. EOF, a reset or
// a timeout is not a refusal and is not redialed.
func pinRefused(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "remote error"
}

// issuerRoot returns the DER certificate in the chain of c that signed
// its leaf, or nil.
func issuerRoot(c *tls.Certificate) []byte {
	if c == nil || len(c.Certificate) < 2 {
		return nil
	}
	leaf := c.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil
		}
	}
	for _, der := range c.Certificate[1:] {
		if ca, err := x509.ParseCertificate(der); err == nil && leaf.CheckSignatureFrom(ca) == nil {
			return der
		}
	}
	return nil
}

func containsDER(list [][]byte, der []byte) bool {
	for _, x := range list {
		if bytes.Equal(x, der) {
			return true
		}
	}
	return false
}

// serveJoin answers one POST /join/v1/join on a join connection, in
// HTTP/1.1 with the data plane as the client, and closes the connection.
func serveJoin(ctx context.Context, tc *tls.Conn, j Joiner) error {
	defer func() { _ = tc.Close() }()
	start := time.Now()
	_ = tc.SetDeadline(start.Add(JoinRequestTimeout))
	// textproto reads header lines without a limit, unlike http.Server.
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(tc, maxJoinHeaderSize+maxJoinBodySize)))
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, maxJoinBodySize+1))
	_ = req.Body.Close()
	if err != nil {
		return err
	}
	_ = tc.SetDeadline(start.Add(JoinTimeout))
	clientIP, _, err := net.SplitHostPort(tc.RemoteAddr().String())
	if err != nil {
		return err
	}
	status, body := handleJoin(ctx, req, raw, clientIP, j)
	ctype := "application/json"
	if status >= http.StatusBadRequest {
		ctype = problem.ContentType
	}
	resp := &http.Response{
		StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Request: req, Close: true,
		Header:        http.Header{"Content-Type": {ctype}, "Cache-Control": {"no-store"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	if err := resp.Write(tc); err != nil {
		return err
	}
	if status != http.StatusCreated {
		// Refused joins back off like failed dials.
		return fmt.Errorf("edgelink: join from %s refused with status %d", clientIP, status)
	}
	return errJoinServed
}

func handleJoin(ctx context.Context, req *http.Request, raw []byte, clientIP string, j Joiner) (int, []byte) {
	if req.URL.Path != JoinPath {
		return problemBody(problem.New(problem.KindNotFound, "The join connection serves only %s.", JoinPath))
	}
	if req.Method != http.MethodPost {
		return problemBody(&problem.Error{Kind: problem.KindInvalidArgument, Type: "bad-request", Code: "method_not_allowed", Detail: "Use POST."})
	}
	var jr enrollapi.JoinRequest
	if len(raw) > maxJoinBodySize || json.Unmarshal(raw, &jr) != nil {
		return problemBody(&problem.Error{Kind: problem.KindInvalidArgument, Type: "bad-request", Code: "invalid_body", Detail: "The body is not a JoinRequest."})
	}
	out, err := j.Join(ctx, jr, clientIP)
	if err != nil {
		return problemBody(err)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return problemBody(err)
	}
	return http.StatusCreated, b
}

func problemBody(err error) (int, []byte) {
	d := problem.From(err)
	d.Instance = JoinPath
	b, _ := json.Marshal(d)
	return d.Status, b
}
