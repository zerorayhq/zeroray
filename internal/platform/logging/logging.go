// Package logging builds the structured JSON logger every ZeroRay binary
// uses (specification section 5.11). Records go to stdout as one JSON object
// per line with the fields time, level, msg and component, plus request_id
// when the context carries one. Attributes whose key is sensitive (see
// DefaultRedactKeys) are replaced with a fixed marker before they are
// written, so a secret passed to a log call by mistake never reaches the
// output. Types that hold secrets implement slog.LogValuer (see
// config.LogValue), because a struct logged as one value is not inspected
// key by key.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"unicode"
)

// Field names shared with api/spec/observability.md.
const (
	KeyComponent = "component"
	KeyRequestID = "request_id"
	// Redacted replaces the value of every sensitive attribute.
	Redacted = "[REDACTED]"
)

// DefaultRedactKeys lists the sensitive words that are always redacted. An
// attribute key is sensitive when, compared case-insensitively and ignoring
// '-' and '_':
//
//   - it contains one of the long words (secret, password, token, ...), so
//     "client_secret", "sessionToken" and "X-Zeroray-CSRF-Token" match;
//   - or one of its words, split at '-', '_', '.' and lower-to-upper case
//     changes, equals one of the short words (pin, dsn, hmac, csrf), so
//     "pkcs11_pin" matches while "ping" and "pinned" do not;
//   - or the whole key equals one of ExactRedactKeys.
//
// Record IDs such as session_id, request_id and grant_jti are not sensitive
// and stay readable; the opaque session secret is session_token.
var DefaultRedactKeys = []string{
	"secret", "password", "passwd", "passphrase", "token", "private_key", "api_key",
	"authorization", "cookie", "credential", "access_grant", "ticket", "database_url",
	"pin", "dsn", "hmac", "csrf", "browser_binding",
}

// ExactRedactKeys are keys that are sensitive only as the whole key,
// compared case-insensitively and ignoring '-' and '_'. "code" is the OIDC
// authorization code of a callback (section 5.2); matching it as a word
// would hide harmless keys such as "status_code" or "error_code".
var ExactRedactKeys = []string{"code", "state", "nonce", "code_verifier"}

// shortWordLimit separates the short words, matched as whole words only,
// from the long words, matched as substrings.
const shortWordLimit = 4

// Redactor decides which attribute keys are sensitive.
type Redactor struct {
	long  []string
	short map[string]struct{}
	exact map[string]struct{}
}

// NewRedactor returns a Redactor for DefaultRedactKeys plus extra.
func NewRedactor(extra ...string) *Redactor {
	r := &Redactor{short: map[string]struct{}{}, exact: map[string]struct{}{}}
	for _, k := range ExactRedactKeys {
		r.exact[normalizeKey(k)] = struct{}{}
	}
	for _, k := range append(append([]string{}, DefaultRedactKeys...), extra...) {
		n := normalizeKey(k)
		if n == "" {
			continue
		}
		if len(n) <= shortWordLimit {
			r.short[n] = struct{}{}
		} else {
			r.long = append(r.long, n)
		}
	}
	return r
}

// Sensitive reports whether values under key must be redacted.
func (r *Redactor) Sensitive(key string) bool {
	n := normalizeKey(key)
	if _, ok := r.exact[n]; ok {
		return true
	}
	for _, w := range r.long {
		if strings.Contains(n, w) {
			return true
		}
	}
	for _, w := range splitWords(key) {
		if _, ok := r.short[w]; ok {
			return true
		}
		if _, ok := r.short[strings.TrimSuffix(w, "s")]; ok {
			return true
		}
	}
	return false
}

var defaultRedactor = NewRedactor()

// IsSensitiveKey reports whether key is sensitive under DefaultRedactKeys.
func IsSensitiveKey(key string) bool { return defaultRedactor.Sensitive(key) }

// splitWords splits a key at '-', '_', '.', spaces and lower-to-upper case
// changes, and lower-cases the words: "pkcs11PIN" gives "pkcs11", "pin".
func splitWords(key string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(key)
	for i, c := range runes {
		switch {
		case c == '-' || c == '_' || c == '.' || c == ' ':
			flush()
			continue
		case unicode.IsUpper(c) && i > 0 && (unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1])):
			flush()
		}
		cur = append(cur, c)
	}
	flush()
	return words
}

// Options configures New.
type Options struct {
	// Component is written to every record as "component" (controlplane,
	// dataplane or ray).
	Component string
	// Level is the minimum level: debug, info, warn or error. Empty means info.
	Level string
	// RedactKeys adds sensitive words to DefaultRedactKeys (same matching
	// rules).
	RedactKeys []string
	// AddSource adds the source file and line to each record.
	AddSource bool
}

// ParseLevel converts a level name to a slog.Level.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("logging: unknown level %q (want debug, info, warn or error)", s)
	}
}

// New returns a JSON logger writing to w.
func New(w io.Writer, opts Options) (*slog.Logger, error) {
	level, err := ParseLevel(opts.Level)
	if err != nil {
		return nil, err
	}
	redactor := NewRedactor(opts.RedactKeys...)
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:     level,
		AddSource: opts.AddSource,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if redactor.Sensitive(a.Key) {
				return slog.String(a.Key, Redacted)
			}
			return a
		},
	})
	logger := slog.New(&contextHandler{Handler: h})
	if opts.Component != "" {
		logger = logger.With(slog.String(KeyComponent, opts.Component))
	}
	return logger, nil
}

func normalizeKey(k string) string {
	k = strings.ToLower(k)
	k = strings.ReplaceAll(k, "-", "")
	return strings.ReplaceAll(k, "_", "")
}

// contextHandler adds request_id from the context to each record that does
// not carry one already, so a record never holds the key twice.
type contextHandler struct {
	slog.Handler
}

func (h *contextHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := RequestID(ctx); id != "" && !hasAttr(r, KeyRequestID) {
		r.AddAttrs(slog.String(KeyRequestID, id))
	}
	return h.Handler.Handle(ctx, r)
}

func (h *contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &contextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h *contextHandler) WithGroup(name string) slog.Handler {
	return &contextHandler{Handler: h.Handler.WithGroup(name)}
}

// hasAttr reports whether r has a top-level attribute named key.
func hasAttr(r slog.Record, key string) bool {
	found := false
	r.Attrs(func(a slog.Attr) bool {
		found = a.Key == key
		return !found
	})
	return found
}
