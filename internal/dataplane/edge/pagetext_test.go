package edge

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// FR-UI-01 (ADR-0057): the data plane pages follow Accept-Language for every
// shipped UI language and fall back to English.
func TestPageLanguage(t *testing.T) {
	cases := map[string]string{
		"":                        "en",
		"de-DE,de;q=0.9,en;q=0.8": "de",
		"it-IT":                   "it",
		"ru":                      "ru",
		"bg-BG,en;q=0.5":          "bg",
		"cs-CZ,cs;q=0.9":          "cs",
		"ro-MD":                   "ro-MD",
		"ro-RO":                   "ro-MD",
		"mo":                      "ro-MD",
		"fr-FR,cs;q=0.7":          "cs",
		"fr-FR,es":                "en",
		"de;q=0,it":               "it",
		"Q=0.000, de":             "de",
		"de;Q=0.000,cs":           "cs",
		"de;level=1;q=0,it":       "it",
		"de; q = 0 ,it":           "it",
		"de;q=0.001,it":           "de",
		"de;q=,it":                "de",
		"de;q=.,it":               "de",
		"de;q=00,it":              "de",
		"de;q=0.0000,it":          "de",
		" CS ":                    "cs",
	}
	for header, want := range cases {
		if got := pageLanguages[pageLanguage(header)]; got != want {
			t.Errorf("pageLanguage(%q) = %s, want %s", header, got, want)
		}
	}
}

func TestPageTextsComplete(t *testing.T) {
	for _, table := range []map[string][7]string{deniedText, errorText} {
		for key, texts := range table {
			for i, text := range texts {
				if strings.TrimSpace(text) == "" {
					t.Errorf("%s: empty text for %s", key, pageLanguages[i])
				}
			}
		}
	}
	for i := range pageLanguages {
		if deniedTitle[i] == "" || errorTitle[i] == "" || signInAgain[i] == "" {
			t.Errorf("missing title for %s", pageLanguages[i])
		}
	}
}

func TestRenderPageCzech(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Accept-Language", "cs-CZ,cs;q=0.9")
	w := httptest.NewRecorder()
	(&Edge{}).renderPage(w, r, http.StatusForbidden, pageData{Reason: "application_disabled"})
	body := w.Body.String()
	if w.Header().Get("Content-Language") != "cs" || !strings.Contains(body, `lang="cs"`) || !strings.Contains(body, "Přístup odepřen") || !strings.Contains(body, "Tato aplikace je vypnutá.") {
		t.Fatalf("Czech page not rendered: %s %q", w.Header().Get("Content-Language"), body)
	}
}
