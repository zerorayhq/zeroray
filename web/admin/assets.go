// Package admin serves the static build of the ZeroRay admin UI (WS7,
// section 5.8). The control plane mounts Handler on its management listener
// next to the Admin API (IF-1), which it routes first under /api/ (ADR-0031).
//
// The build comes from `npm run build` in this directory (output dist/app)
// and is embedded at compile time. Without a build, Handler answers 503.
package admin

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

//go:embed all:dist
var dist embed.FS

// ContentSecurityPolicy is the strict policy of every admin UI response
// (section 8.3): no inline script or style, nothing from other origins, no
// framing, and Trusted Types so no script can reach DOM injection sinks.
// The replay player decodes frames with createImageBitmap, so no blob: source is needed.
const ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; " +
	"frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"

// AssetPrefix is the path prefix of every file of the build (Vite base).
const AssetPrefix = "/ui/"

// APIPrefix is never answered by this handler: the Admin API owns it.
const APIPrefix = "/api/"

// SetSecurityHeaders sets the headers every admin UI page carries (section
// 8.3). HSTS belongs to the TLS listener of the control plane.
func SetSecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", ContentSecurityPolicy)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
}

// Build returns the embedded build output, or nil when the package was
// compiled without one.
func Build() fs.FS {
	sub, err := fs.Sub(dist, "dist/app")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil
	}
	return sub
}

// Handler serves the embedded build. See NewHandler.
func Handler() http.Handler { return NewHandler(Build()) }

// NewHandler serves an admin UI build from fsys:
//
//   - files under AssetPrefix (for example /ui/assets/index-1a2b.js); hashed
//     files under assets/ are cached for a year;
//   - 404 for unknown files under AssetPrefix and for anything under
//     APIPrefix that reaches it;
//   - the single-page application (index.html) for every other path, so
//     deep links such as /policies/{id} work after a reload.
//
// Only GET and HEAD are allowed. A nil fsys answers 503.
func NewHandler(fsys fs.FS) http.Handler {
	var index []byte
	if fsys != nil {
		index, _ = fs.ReadFile(fsys, "index.html")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetSecurityHeaders(w.Header())
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p := path.Clean("/" + r.URL.Path)
		if strings.HasPrefix(p+"/", APIPrefix) {
			http.NotFound(w, r)
			return
		}
		if index == nil {
			http.Error(w, "admin UI assets are not built", http.StatusServiceUnavailable)
			return
		}
		if strings.HasPrefix(p+"/", AssetPrefix) {
			serveFile(w, r, fsys, strings.TrimPrefix(p, AssetPrefix))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(index)
		}
	})
}

func serveFile(w http.ResponseWriter, r *http.Request, fsys fs.FS, rel string) {
	if rel == "" || rel == "." || rel == "index.html" || !fs.ValidPath(rel) {
		http.NotFound(w, r)
		return
	}
	data, err := fs.ReadFile(fsys, rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if strings.HasPrefix(rel, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, path.Base(rel), time.Time{}, bytes.NewReader(data))
}
