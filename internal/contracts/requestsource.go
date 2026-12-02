package contracts

import "context"

// RequestSource is the client context of an Admin API request (section 5.9,
// IF-1). WS1's middleware fills it from the trusted-proxy client address and
// stores it with WithRequestSource before authentication. WS2 reads it for
// the per-IP failure limit on bearer authentication and every workstream
// reads it for the source of its IF-8 audit events (issue #31).
type RequestSource struct {
	// ClientIP is the client address after trusted-proxy evaluation, as
	// canonical IPv4 or IPv6 text without a port (IF-8 source.ip).
	ClientIP string
	// UserAgent is the User-Agent request header. It is untrusted client
	// input; the middleware truncates it to 1024 characters (IF-8
	// source.user_agent) before storing it.
	UserAgent string
	// RequestID is the request ID that also appears in problem responses
	// and logs.
	RequestID string
}

type requestSourceKey struct{}

// WithRequestSource returns a copy of ctx that carries src.
func WithRequestSource(ctx context.Context, src RequestSource) context.Context {
	return context.WithValue(ctx, requestSourceKey{}, src)
}

// RequestSourceFromContext returns the source stored by WithRequestSource.
// It reports false for contexts outside an Admin API request.
func RequestSourceFromContext(ctx context.Context) (RequestSource, bool) {
	src, ok := ctx.Value(requestSourceKey{}).(RequestSource)
	return src, ok
}
