package logging

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"time"
)

// HeaderRequestID carries the request ID between components over HTTP. gRPC
// calls carry it in the metadata key MetadataRequestID.
const (
	HeaderRequestID   = "X-Request-ID"
	MetadataRequestID = "x-request-id"
	maxRequestIDLen   = 128
)

type requestIDKey struct{}

// WithRequestID returns a context carrying id.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey{}, id)
}

// RequestID returns the request ID stored in ctx, or "".
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// NewRequestID returns a new request ID: a UUIDv7 (RFC 9562) in canonical
// lower-case form (api/spec/observability.md section 4.1).
func NewRequestID() string {
	return newUUIDv7(time.Now())
}

func newUUIDv7(now time.Time) string {
	var b [16]byte
	_, _ = rand.Read(b[6:])       // crypto/rand.Read never returns an error.
	ms := uint64(now.UnixMilli()) // #nosec G115 -- times before 1970 do not occur.
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], ms)
	copy(b[0:6], ts[2:8])
	b[6] = 0x70 | (b[6] & 0x0f) // version 7
	b[8] = 0x80 | (b[8] & 0x3f) // RFC 9562 variant
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// ValidRequestID reports whether an incoming ID is acceptable: an opaque token
// of 1 to 128 characters from [A-Za-z0-9._:-] (api/spec/observability.md
// section 4.1). Anything else is replaced, so a client cannot inject log
// content through the header.
func ValidRequestID(id string) bool {
	if id == "" || len(id) > maxRequestIDLen {
		return false
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}

// Middleware adopts a valid incoming X-Request-ID or creates one, stores it in
// the request context and echoes it in the response header. It is meant for
// listeners whose callers are trusted to set request IDs (other ZeroRay
// components, the observability scrapers); public listeners use
// TrustedMiddleware.
func Middleware(next http.Handler) http.Handler {
	return TrustedMiddleware(func(*http.Request) bool { return true }, next)
}

// TrustedMiddleware adopts a valid incoming X-Request-ID only when trusted
// reports that the request came through a trusted proxy (for example the
// operator's load balancer in front of the data plane); otherwise it
// generates a new ID (api/spec/observability.md section 4.1).
func TrustedMiddleware(trusted func(*http.Request) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(HeaderRequestID)
		if !ValidRequestID(id) || trusted == nil || !trusted(r) {
			id = NewRequestID()
		}
		w.Header().Set(HeaderRequestID, id)
		next.ServeHTTP(w, r.WithContext(WithRequestID(r.Context(), id)))
	})
}
