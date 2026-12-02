package siem

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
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
)

func examples(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(examplesDir, "[0-9]*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no audit examples: %v", err)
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

// TestFormatVectors_FR_AUD_04 renders every IF-8 example in CEF and in the
// key-value format and compares with the contract's test vectors.
func TestFormatVectors_FR_AUD_04(t *testing.T) {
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
