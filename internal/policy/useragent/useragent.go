// Package useragent derives the browser and operating system families of
// the policy rules browser, browser_min_version and os (specification
// section 7.3, api/spec/policy-evaluation.md section 4.1) from the
// User-Agent header and the User-Agent Client Hints. It is pure: no I/O and
// no state, so the policy library and the control plane share it.
//
// Both inputs are client-controlled. The result is a hygiene signal, never
// proof of device state (section 7.3); ADR-0032 records the recognition
// rules: Client Hints win over the User-Agent when they name a brand or a
// platform, Chromium-based browsers other than Chrome and Edge are not
// recognized, and anything ambiguous is "not recognized" rather than a guess.
package useragent

import (
	"strconv"
	"strings"
)

// Browser families (api/schema/policy.json).
const (
	Chrome  = "chrome"
	Firefox = "firefox"
	Edge    = "edge"
	Safari  = "safari"
)

// OS families (api/schema/policy.json).
const (
	Windows  = "windows"
	MacOS    = "macos"
	Linux    = "linux"
	IOS      = "ios"
	Android  = "android"
	ChromeOS = "chromeos"
)

// Browser is a recognized browser.
type Browser struct {
	Family string
	Major  int
}

// Result is what the policy rules see. A nil Browser or an empty OS means
// not recognized, which makes the browser, browser_min_version and os rules
// false.
type Result struct {
	Browser *Browser
	OS      string
}

// maxInput bounds the work on hostile headers.
const maxInput = 1024

// Parse derives the browser and OS. hints are the Client Hints headers keyed
// by lower-case header name (edge.v1.RequestContext.client_hints).
func Parse(userAgent string, hints map[string]string) Result {
	if len(userAgent) > maxInput {
		userAgent = userAgent[:maxInput]
	}
	var r Result
	if b, ok := browserFromHints(hints); ok {
		r.Browser = b
	} else {
		r.Browser = browserFromUA(userAgent)
	}
	if os, ok := osFromHints(hints); ok {
		r.OS = os
	} else {
		r.OS = osFromUA(userAgent)
	}
	return r
}

// tokenVersion returns the major version after token (for example
// "Firefox/") and whether the token is present with a numeric version.
func tokenVersion(ua, token string) (int, bool) {
	i := strings.Index(ua, token)
	if i < 0 {
		return 0, false
	}
	return leadingInt(ua[i+len(token):])
}

func leadingInt(s string) (int, bool) {
	n := 0
	for n < len(s) && n < 6 && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	if n == 0 {
		return 0, false
	}
	v, err := strconv.Atoi(s[:n])
	return v, err == nil
}

// unrecognizedTokens mark browsers outside the four families, including
// Chromium- and WebKit-based ones that also carry a Chrome or Safari token.
var unrecognizedTokens = []string{
	"OPR/", "Opera", "OPT/", "SamsungBrowser/", "YaBrowser/", "UCBrowser/", "Vivaldi/", "Brave/",
	"DuckDuckGo/", "Whale/", "MiuiBrowser/", "HuaweiBrowser/", "Silk/", "MSIE ", "Trident/",
	"GSA/", "FBAN/", "FBAV/", "Instagram", "Electron/", "HeadlessChrome/", "PhantomJS/", "SeaMonkey/",
}

func browserFromUA(ua string) *Browser {
	if ua == "" {
		return nil
	}
	for _, t := range unrecognizedTokens {
		if strings.Contains(ua, t) {
			return nil
		}
	}
	for _, c := range []struct{ token, family string }{
		{"Edg/", Edge}, {"EdgA/", Edge}, {"EdgiOS/", Edge},
		{"FxiOS/", Firefox}, {"CriOS/", Chrome},
	} {
		if v, ok := tokenVersion(ua, c.token); ok {
			return &Browser{Family: c.family, Major: v}
		}
	}
	if v, ok := tokenVersion(ua, "Firefox/"); ok {
		return &Browser{Family: Firefox, Major: v}
	}
	if v, ok := tokenVersion(ua, "Chrome/"); ok {
		if strings.Contains(ua, "Chromium/") {
			return nil
		}
		return &Browser{Family: Chrome, Major: v}
	}
	if strings.Contains(ua, "Safari/") && strings.Contains(ua, "AppleWebKit/") {
		if v, ok := tokenVersion(ua, "Version/"); ok {
			return &Browser{Family: Safari, Major: v}
		}
	}
	return nil
}

func osFromUA(ua string) string {
	switch {
	case ua == "":
		return ""
	case strings.Contains(ua, "Windows Phone"):
		return ""
	case strings.Contains(ua, "Windows NT"):
		return Windows
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad") || strings.Contains(ua, "iPod"):
		return IOS
	case strings.Contains(ua, "Android"):
		return Android
	case strings.Contains(ua, "CrOS "):
		return ChromeOS
	case strings.Contains(ua, "Macintosh") || strings.Contains(ua, "Mac OS X"):
		return MacOS
	case strings.Contains(ua, "Linux") || strings.Contains(ua, "X11"):
		return Linux
	}
	return ""
}

// unquote strips one pair of double quotes, as in sf-string values.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func osFromHints(h map[string]string) (string, bool) {
	p, ok := h["sec-ch-ua-platform"]
	if !ok || len(p) > maxInput {
		return "", false
	}
	switch strings.ToLower(unquote(p)) {
	case "windows":
		return Windows, true
	case "macos":
		return MacOS, true
	case "linux":
		return Linux, true
	case "android":
		return Android, true
	case "chrome os", "chromeos", "chromium os":
		return ChromeOS, true
	case "ios":
		return IOS, true
	}
	// "Unknown", empty or anything else: fall back to the User-Agent.
	return "", false
}

// brandEntry is one member of a Sec-CH-UA brand list.
type brandEntry struct {
	brand string
	major int
}

// parseBrands parses an RFC 8941 list of brands such as
// `"Chromium";v="140", "Google Chrome";v="140", "Not.A/Brand";v="99"`. It
// reports false when the header has no well-formed entry.
func parseBrands(s string) ([]brandEntry, bool) {
	var out []brandEntry
	for _, item := range splitList(s) {
		parts := strings.Split(item, ";")
		brand := strings.TrimSpace(parts[0])
		if len(brand) < 2 || brand[0] != '"' || brand[len(brand)-1] != '"' {
			continue
		}
		e := brandEntry{brand: brand[1 : len(brand)-1]}
		for _, p := range parts[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && k == "v" {
				e.major, _ = leadingInt(unquote(v))
			}
		}
		out = append(out, e)
	}
	return out, len(out) > 0
}

// splitList splits on commas outside double quotes.
func splitList(s string) []string {
	var out []string
	inQuote, start := false, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			inQuote = !inQuote
		case ',':
			if !inQuote {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	return append(out, s[start:])
}

// isGrease reports a GREASE brand, which browsers add to keep parsers
// tolerant ("Not A(Brand", "Not)A;Brand", "Not.A/Brand").
func isGrease(brand string) bool {
	return strings.HasPrefix(brand, "Not") && strings.Contains(brand, "Brand")
}

// browserFromHints reads Sec-CH-UA-Full-Version-List, else Sec-CH-UA. It
// reports false when neither names a brand, so the User-Agent decides.
// Edge wins over Chrome; a list with only Chromium or another brand is not
// recognized (ADR-0032).
func browserFromHints(h map[string]string) (*Browser, bool) {
	for _, name := range []string{"sec-ch-ua-full-version-list", "sec-ch-ua"} {
		v, ok := h[name]
		if !ok || len(v) > maxInput {
			continue
		}
		brands, ok := parseBrands(v)
		if !ok {
			continue
		}
		var real []brandEntry
		for _, b := range brands {
			if !isGrease(b.brand) {
				real = append(real, b)
			}
		}
		if len(real) == 0 {
			continue
		}
		var chrome, edge *brandEntry
		other := false
		for i := range real {
			switch real[i].brand {
			case "Google Chrome":
				chrome = &real[i]
			case "Microsoft Edge":
				edge = &real[i]
			case "Chromium":
			default:
				other = true
			}
		}
		switch {
		case edge != nil && edge.major > 0:
			return &Browser{Family: Edge, Major: edge.major}, true
		case edge != nil:
			// Edge wins over Chrome (ADR-0032 point 2), but without a
			// usable version it cannot be classified.
			return nil, true
		case other:
			return nil, true
		case chrome != nil && chrome.major > 0:
			return &Browser{Family: Chrome, Major: chrome.major}, true
		}
		return nil, true
	}
	return nil, false
}
