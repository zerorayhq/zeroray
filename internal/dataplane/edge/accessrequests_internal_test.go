package edge

import (
	"strings"
	"testing"
)

// TestValidJustification covers FR-POL-09 and the IF-6
// AccessRequestCreate.justification schema: 1 to 1000 characters, at least
// one that is not a space, no-break space (U+00A0) or control character,
// and no control character other than line feed.
func TestValidJustification(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want bool
	}{
		{"plain text", "Month-end close (ticket FIN-2211).", true},
		{"line feed allowed", "Month-end close:\nticket FIN-2211", true},
		{"text between no-break spaces", "\u00a0ok\u00a0", true},
		{"empty", "", false},
		{"spaces only", "   ", false},
		{"no-break space only", "\u00a0", false},
		{"no-break spaces only", "\u00a0\u00a0\u00a0", false},
		{"spaces, no-break spaces and line feeds only", " \u00a0\n\u00a0 ", false},
		{"tab", "a\tb", false},
		{"C1 control", "a\u0085b", false},
		{"invalid UTF-8", "a\xffb", false},
		{"1000 characters", strings.Repeat("é", maxJustificationChars), true},
		{"1001 characters", strings.Repeat("é", maxJustificationChars+1), false},
	} {
		if got := validJustification(tc.in); got != tc.want {
			t.Errorf("%s: validJustification(%q) = %v, want %v", tc.name, tc.in, got, tc.want)
		}
	}
}
