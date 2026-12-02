package main

import (
	"net/http"

	"github.com/zerorayhq/zeroray/web/admin"
)

// verdictPath is the webhook verdict API of WS3 (section 6.8, webhook.yaml).
const verdictPath = "/api/webhook/v1/verdicts"

// managementHandler routes the management listener (section 4.1): the
// Admin API and everything else under /api/ first, the webhook verdict API
// when WS3 provides it, and the admin UI for every other path, with its
// assets under /ui/ and the single-page application elsewhere (WS7,
// ADR-0031 item 5). Every response carries HSTS (section 8.3): the listener
// serves only TLS.
func managementHandler(api, verdicts http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(admin.APIPrefix, api)
	if verdicts != nil {
		mux.Handle(verdictPath, verdicts)
	}
	mux.Handle("/", admin.Handler())
	return withHSTS(mux)
}

// hstsValue is the Strict-Transport-Security header of the management
// listener, the same as the portal's.
const hstsValue = "max-age=63072000; includeSubDomains; preload"

// withHSTS sets Strict-Transport-Security on every response before the
// wrapped handler writes it.
func withHSTS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", hstsValue)
		next.ServeHTTP(w, r)
	})
}
