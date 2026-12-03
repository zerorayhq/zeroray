package siem

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

const (
	examplesDir = "../../../../api/schema/examples/audit-event"
	vectorsDir  = "../../../../api/spec/testdata/audit-export"
	schemaFile  = "../../../../api/schema/audit-event.json"
	mappingFile = "../../../../api/spec/audit-cef-mapping.md"
)

// exampleDirs are the directories of valid IF-8 examples. The examples of
// time-limited access (ADR-0069 "Contract files") live in a subdirectory and
// continue the chain of the top-level ones; their vectors share vectorsDir.
var exampleDirs = []string{examplesDir, filepath.Join(examplesDir, "temporary-access")}

func examples(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, dir := range exampleDirs {
		f, err := filepath.Glob(filepath.Join(dir, "[0-9]*.json"))
		if err != nil || len(f) == 0 {
			t.Fatalf("no audit examples in %s: %v", dir, err)
		}
		files = append(files, f...)
	}
	return files
}

func decode(t *testing.T, file string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := audit.DecodeEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func vector(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorsDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(string(raw), "\n")
}

// TestFormatVectors_FR_AUD_04_FR_AUD_05 renders every IF-8 example in CEF
// and in the key-value format and compares with the contract's test vectors,
// including the access request and temporary grant examples (FR-AUD-05).
func TestFormatVectors_FR_AUD_04_FR_AUD_05(t *testing.T) {
	for _, f := range examples(t) {
		base := strings.TrimSuffix(filepath.Base(f), ".json")
		t.Run(base, func(t *testing.T) {
			ev := decode(t, f)
			cef, err := FormatCEF(ev, "1.0.0")
			if err != nil {
				t.Fatal(err)
			}
			if want := vector(t, base+".cef"); cef != want {
				t.Errorf("CEF mismatch\n got: %s\nwant: %s", cef, want)
			}
			kv, err := FormatKV(ev)
			if err != nil {
				t.Fatal(err)
			}
			if want := vector(t, base+".kv"); kv != want {
				t.Errorf("KV mismatch\n got: %s\nwant: %s", kv, want)
			}
		})
	}
}

var syslogHeader = regexp.MustCompile(`^<(\d+)>1 (\S+) (\S+) zeroray - (\S+) - (.*)$`)

// TestSyslogMessage_FR_AUD_04 checks the RFC 5424 envelope: priority from
// facility and severity, timestamp, hostname, MSGID and the body.
func TestSyslogMessage_FR_AUD_04(t *testing.T) {
	ev := decode(t, filepath.Join(examplesDir, "02-access-deny.json"))
	for _, format := range []string{"cef", "kv"} {
		m, err := Message(ev, format, "cp-1", "1.0.0", defaultFacility)
		if err != nil {
			t.Fatal(err)
		}
		g := syslogHeader.FindSubmatch(m)
		if g == nil {
			t.Fatalf("%s: not an RFC 5424 message: %s", format, m)
		}
		if string(g[3]) != "cp-1" {
			t.Errorf("%s: hostname %s", format, g[3])
		}
		if string(g[4]) != "access.deny" {
			t.Errorf("%s: MSGID %s", format, g[4])
		}
		want := vector(t, "02-access-deny."+format)
		if !bytes.Equal(g[5], []byte(want)) {
			t.Errorf("%s: body mismatch\n got: %s\nwant: %s", format, g[5], want)
		}
		if p := string(g[1]); !strings.HasPrefix(p, "10") { // 13*8 = 104..111
			t.Errorf("%s: priority %s outside facility 13", format, p)
		}
	}
	if _, err := Message(ev, "xml", "h", "1", defaultFacility); err == nil {
		t.Error("unknown format accepted")
	}
}

// TestNameTableCoversSchema_FR_AUD_04 keeps the CEF name table in step with
// the schema's class and action pairs.
func TestNameTableCoversSchema_FR_AUD_04(t *testing.T) {
	raw, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range examples(t) {
		ev := decode(t, f)
		sig := ev["class"].(string) + "." + ev["action"].(string)
		if _, ok := names[sig]; !ok {
			t.Errorf("no CEF name for %s", sig)
		}
	}
	for sig := range names {
		action := sig[strings.IndexByte(sig, '.')+1:]
		if !bytes.Contains(raw, []byte(`"`+action+`"`)) {
			t.Errorf("name table entry %s not in schema", sig)
		}
	}
}

// mappingRow matches a row of the signature table of
// api/spec/audit-cef-mapping.md section 4.
var mappingRow = regexp.MustCompile("^\\| `([a-z]+\\.[a-z0-9_-]+)` \\| ([^|]*[^| ]) \\| ([0-9]+) / ([0-9]+) \\|$")

// contractNameTable reads the signature table of section 4 of the IF-8
// mapping. It fails on a missing or empty table, on a row it cannot parse
// and on a duplicate signature ID, so that a format change can never drop
// rows silently.
func contractNameTable(t *testing.T) map[string]eventName {
	t.Helper()
	raw, err := os.ReadFile(mappingFile)
	if err != nil {
		t.Fatal(err)
	}
	const (
		heading   = "## 4. CEF mapping"
		header    = "| Signature ID | Name | Severity success / failure |"
		separator = "| --- | --- | --- |"
	)
	lines := strings.Split(string(raw), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t\r")
	}
	i := slices.Index(lines, heading)
	if i < 0 {
		t.Fatalf("%s: no %q section", mappingFile, heading)
	}
	for i++; i < len(lines) && lines[i] != header; i++ {
		if strings.HasPrefix(lines[i], "#") {
			t.Fatalf("%s: no signature table in %q", mappingFile, heading)
		}
	}
	if i+1 >= len(lines) || lines[i+1] != separator {
		t.Fatalf("%s: signature table header or separator not found", mappingFile)
	}
	table := map[string]eventName{}
	for _, line := range lines[i+2:] {
		if line == "" || strings.HasPrefix(line, "#") {
			break
		}
		if !strings.HasPrefix(line, "|") {
			t.Fatalf("%s: line %q inside the signature table", mappingFile, line)
		}
		g := mappingRow.FindStringSubmatch(line)
		if g == nil {
			t.Fatalf("%s: cannot parse signature row %q", mappingFile, line)
		}
		if _, dup := table[g[1]]; dup {
			t.Fatalf("%s: duplicate signature ID %s", mappingFile, g[1])
		}
		ok, err1 := strconv.Atoi(g[3])
		fail, err2 := strconv.Atoi(g[4])
		if err1 != nil || err2 != nil {
			t.Fatalf("%s: severities of %q", mappingFile, line)
		}
		table[g[1]] = eventName{g[2], ok, fail}
	}
	if len(table) == 0 {
		t.Fatalf("%s: signature table is empty", mappingFile)
	}
	return table
}

// TestNameTableMatchesContract_FR_AUD_04_FR_AUD_05 checks that the CEF name
// table is exactly the contract's table: same signature IDs, names and
// severities. It covers the access request and temporary grant actions of
// ADR-0069 and every other action the table lists.
func TestNameTableMatchesContract_FR_AUD_04_FR_AUD_05(t *testing.T) {
	contract := contractNameTable(t)
	for sig, want := range contract {
		if got, ok := names[sig]; !ok {
			t.Errorf("%s: missing from the name table", sig)
		} else if got != want {
			t.Errorf("%s: name table %+v, contract %+v", sig, got, want)
		}
	}
	for sig := range names {
		if _, ok := contract[sig]; !ok {
			t.Errorf("%s: not in the contract table", sig)
		}
	}
}

// contractSyslogSeverity is the CEF to RFC 5424 severity mapping of section
// 3 of the IF-8 mapping, written out independently of the formatter.
func contractSyslogSeverity(cef int) int {
	switch {
	case cef <= 3:
		return 6 // informational
	case cef <= 6:
		return 5 // notice
	case cef <= 8:
		return 4 // warning
	default:
		return 2 // critical
	}
}

// TestTemporaryAccessCEF_FR_AUD_04_FR_AUD_05 renders the ADR-0069 actions
// with their own names and severities instead of the fallback for unknown
// actions.
func TestTemporaryAccessCEF_FR_AUD_04_FR_AUD_05(t *testing.T) {
	ev := decode(t, filepath.Join(examplesDir, "temporary-access", "14-access-request-create.json"))
	cases := []struct {
		action, name string
		sev          int
	}{
		{"request_create", "Access requested", 3},
		{"request_approve", "Access request approved", 5},
		{"request_reject", "Access request rejected", 3},
		{"request_cancel", "Access request cancelled", 2},
		{"request_expire", "Access request expired", 3},
		{"grant_revoke", "Temporary access revoked", 5},
		{"grant_expire", "Temporary access expired", 3},
		{"grant_use", "Temporary access used", 4},
	}
	for _, c := range cases {
		// The emitters write these actions with outcome success only
		// (ADR-0069 decision 9); failure is rendered for coverage of the
		// table's second severity column, which equals the first here.
		for _, outcome := range []string{"success", "failure"} {
			ev["action"], ev["outcome"] = c.action, outcome
			cef, err := FormatCEF(ev, "1.0.0")
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("|access.%s|%s|%d|", c.action, c.name, c.sev)
			if !strings.Contains(cef, want) {
				t.Errorf("%s %s: header %q not in %s", c.action, outcome, want, cef)
			}
			m, err := Message(ev, "kv", "cp-1", "1.0.0", defaultFacility)
			if err != nil {
				t.Fatal(err)
			}
			p := fmt.Sprintf("<%d>1 ", defaultFacility*8+contractSyslogSeverity(c.sev))
			if !bytes.HasPrefix(m, []byte(p)) {
				t.Errorf("%s %s: priority, got %.12s want %s", c.action, outcome, m, p)
			}
		}
	}
}

// TestCEFTruncation_FR_AUD_04 caps msg and escapes header and extension
// values.
func TestCEFTruncation_FR_AUD_04(t *testing.T) {
	ev := decode(t, filepath.Join(examplesDir, "09-admin-update.json"))
	ev["details"] = map[string]any{"note": strings.Repeat("x=|\\\n", 3000)}
	cef, err := FormatCEF(ev, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(cef, " msg=")
	if i < 0 {
		t.Fatalf("no msg: %s", cef)
	}
	if strings.ContainsAny(cef, "\n\r") {
		t.Error("newline not escaped")
	}
	if !strings.HasSuffix(cef, truncMarker) {
		t.Error("msg has no truncation marker")
	}
	if n := len([]rune(cef[i+5:])); n > 4*cefMsgMax {
		t.Errorf("msg not truncated: %d runes", n)
	}
	kv, err := FormatKV(ev)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(kv, "\n\r") {
		t.Error("kv newline not escaped")
	}
}

// TestBacklogFromWS10_FR_MON_02 covers ADR-0030: with WS10's backlog gauge passed in,
// the service registers nothing itself and sets that gauge.
func TestBacklogFromWS10_FR_MON_02(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://unused@127.0.0.1:1/unused")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	sink, err := audit.New(pool, audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	vec := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "zeroray_controlplane_siem_backlog_events"}, []string{"endpoint"})
	s, err := New(Deps{Pool: pool, Audit: sink, Backlog: vec, Metrics: reg})
	if err != nil {
		t.Fatal(err)
	}
	if fams, _ := reg.Gather(); len(fams) != 0 {
		t.Fatalf("registered %d families despite the WS10 gauge", len(fams))
	}
	if s.backlog != vec {
		t.Fatal("given gauge not used")
	}
	own := prometheus.NewRegistry()
	s2, err := New(Deps{Pool: pool, Audit: sink, Metrics: own})
	if err != nil {
		t.Fatal(err)
	}
	s2.backlog.WithLabelValues("x").Set(1)
	if fams, _ := own.Gather(); len(fams) != 1 {
		t.Fatalf("registered %d families, want 1", len(fams))
	}
}

// TestUnknownActionFallback_FR_AUD_04: an action the name table does not
// list yet is rendered with its signature as the name instead of stalling
// the destination (ADR-0037 item 13).
func TestUnknownActionFallback_FR_AUD_04(t *testing.T) {
	ev := decode(t, filepath.Join(examplesDir, "02-access-deny.json"))
	ev["class"], ev["action"] = "system", "future_action"
	cef, err := FormatCEF(ev, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cef, "|system.future_action|system.future_action|") {
		t.Fatalf("fallback CEF header: %s", cef)
	}
	for outcome, sev := range map[string]string{"success": "|5|", "failure": "|7|"} {
		ev["outcome"] = outcome
		if cef, _ := FormatCEF(ev, "1.0.0"); !strings.Contains(cef, "future_action"+sev) {
			t.Errorf("%s severity: %s", outcome, cef)
		}
	}
	delete(ev, "action")
	if _, err := FormatCEF(ev, "1.0.0"); err == nil {
		t.Error("event without action rendered")
	}
}
