package edgelink

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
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
