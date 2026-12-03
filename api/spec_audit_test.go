package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// This file checks the IF-8 examples against the rules in
// api/spec/audit-cef-mapping.md: the hash chain over RFC 8785 canonical JSON,
// and the CEF and structured key-value renderings. The renderings are stored
// as test vectors in api/spec/testdata/audit-export/ for WS9.
//
// Regenerate hashes and renderings with:
//
//	go test ./api -run TestAuditExamples -args -update-audit-vectors

var updateAuditVectors = flag.Bool("update-audit-vectors", false, "rewrite audit example hashes and api/spec/testdata/audit-export/")

const (
	auditExamplesDir = "schema/examples/audit-event"
	auditExportDir   = "spec/testdata/audit-export"
	auditVectorVer   = "1.0.0"
	auditZeroHash    = "0000000000000000000000000000000000000000000000000000000000000000"
	cefMsgMax        = 1023
	kvDetailsMax     = 8192
	auditTruncMarker = "...[truncated]"
)

// ---- RFC 8785 canonicalization (subset: integers only, as the schema requires) ----

func auditJCS(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := auditJCSWrite(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func auditJCSWrite(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case json.Number:
		i, err := strconv.ParseInt(x.String(), 10, 64)
		if err != nil {
			f, ferr := x.Float64()
			if ferr != nil || f != float64(int64(f)) {
				return fmt.Errorf("non-integer number %s", x)
			}
			i = int64(f)
		}
		b.WriteString(strconv.FormatInt(i, 10))
	case string:
		auditJCSString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := auditJCSWrite(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return auditUTF16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			auditJCSString(b, k)
			b.WriteByte(':')
			if err := auditJCSWrite(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported type %T", v)
	}
	return nil
}

func auditUTF16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

func auditJCSString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

func auditDecodeJSON(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

// auditHash computes the chain hash of an event: SHA-256 over the canonical
// JSON of the event without the hash member.
func auditHash(ev map[string]any) (string, error) {
	c := make(map[string]any, len(ev))
	for k, v := range ev {
		if k != "hash" {
			c[k] = v
		}
	}
	b, err := auditJCS(c)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// ---- CEF and key-value renderings ----

type auditName struct {
	name    string
	success int
	failure int
}

// auditNames is the table of section 4 of audit-cef-mapping.md.
var auditNames = map[string]auditName{
	"access.allow":               {"Access allowed", 3, 3},
	"access.deny":                {"Access denied", 5, 5},
	"access.session_start":       {"Application session started", 3, 5},
	"access.session_end":         {"Application session ended", 3, 5},
	"access.revoke":              {"Access revoked", 5, 5},
	"access.recording_start":     {"Session recording started", 3, 7},
	"access.recording_end":       {"Session recording ended", 3, 7},
	"access.request_create":      {"Access requested", 3, 3},
	"access.request_approve":     {"Access request approved", 5, 5},
	"access.request_reject":      {"Access request rejected", 3, 3},
	"access.request_cancel":      {"Access request cancelled", 2, 2},
	"access.request_expire":      {"Access request expired", 3, 3},
	"access.grant_revoke":        {"Temporary access revoked", 5, 5},
	"access.grant_expire":        {"Temporary access expired", 3, 3},
	"access.grant_use":           {"Temporary access used", 4, 4},
	"auth.login":                 {"User login", 3, 5},
	"auth.logout":                {"User logout", 3, 3},
	"auth.refresh":               {"Session refreshed", 2, 5},
	"auth.expire":                {"Session expired", 3, 3},
	"auth.terminate":             {"Session terminated", 5, 5},
	"auth.lockout":               {"Login locked out", 7, 7},
	"admin.create":               {"Configuration object created", 4, 6},
	"admin.update":               {"Configuration object changed", 4, 6},
	"admin.delete":               {"Configuration object deleted", 5, 6},
	"admin.invoke":               {"Administrative action", 4, 6},
	"admin.replay":               {"Recording replayed", 5, 6},
	"admin.export":               {"Recording exported", 6, 6},
	"system.ray_enroll":          {"Ray enrolled", 4, 7},
	"system.dataplane_join":      {"Data plane joined", 4, 7},
	"system.certificate_issue":   {"Certificate issued", 3, 7},
	"system.certificate_renew":   {"Certificate renewed", 3, 7},
	"system.certificate_failure": {"Certificate operation failed", 7, 7},
	"system.key_rotate":          {"Signing key rotated", 4, 8},
	"system.component_state":     {"Component state changed", 3, 7},
	"system.checkpoint":          {"Audit checkpoint written", 3, 8},
	"system.prune":               {"Audit events pruned", 4, 8},
	"system.recording_delete":    {"Recording deleted by retention", 4, 7},
	"system.chain_verify":        {"Audit chain verified", 3, 10},
	"system.siem_delivery":       {"SIEM delivery state", 3, 7},
	"system.host_key_pin":        {"SSH host key pinned on first use", 4, 7},
	"system.host_key_mismatch":   {"SSH host key mismatch", 8, 8},
	"system.lockout":             {"Enrollment locked out", 7, 7},
}

func auditStr(m map[string]any, path ...string) (string, bool) {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = mm[p]
		if !ok {
			return "", false
		}
	}
	s, ok := cur.(string)
	return s, ok
}

func auditTruncate(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-len(auditTruncMarker)]) + auditTruncMarker
}

var cefHeaderEsc = strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r", " ", "\n", " ")
var cefValueEsc = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r", `\r`, "\n", `\n`)
var kvValueEsc = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", `\r`, "\n", `\n`, "\t", `\t`)

func renderCEF(ev map[string]any, version string) (string, error) {
	class, _ := auditStr(ev, "class")
	action, _ := auditStr(ev, "action")
	outcome, _ := auditStr(ev, "outcome")
	n, ok := auditNames[class+"."+action]
	if !ok {
		return "", fmt.Errorf("no name for %s.%s", class, action)
	}
	sev := n.success
	if outcome == "failure" {
		sev = n.failure
	}
	ts, _ := auditStr(ev, "time")
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return "", err
	}
	details, err := auditJCS(ev["details"])
	if err != nil {
		return "", err
	}
	var ext []string
	add := func(k, v string) { ext = append(ext, k+"="+cefValueEsc.Replace(v)) }
	addOpt := func(k string, path ...string) {
		if v, ok := auditStr(ev, path...); ok {
			add(k, v)
		}
	}
	addLabeled := func(k, label string, path ...string) {
		if v, ok := auditStr(ev, path...); ok {
			add(k, v)
			add(k+"Label", label)
		}
	}
	add("rt", strconv.FormatInt(t.UnixMilli(), 10))
	addOpt("externalId", "id")
	addOpt("cat", "class")
	addOpt("act", "action")
	addOpt("outcome", "outcome")
	addOpt("deviceProcessName", "component")
	addOpt("suid", "actor", "id")
	addOpt("suser", "actor", "name")
	addOpt("src", "source", "ip")
	addOpt("requestClientApplication", "source", "user_agent")
	if tt, _ := auditStr(ev, "target", "type"); tt == "application" {
		addOpt("dhost", "target", "name")
	} else if tt == "user" {
		addOpt("duser", "target", "name")
	}
	addLabeled("cs1", "sessionId", "session_id")
	addLabeled("cs2", "requestId", "request_id")
	addLabeled("cs3", "actorType", "actor", "type")
	addLabeled("cs4", "identityProvider", "actor", "idp")
	addLabeled("cs5", "targetType", "target", "type")
	addLabeled("cs6", "targetId", "target", "id")
	addLabeled("flexString1", "eventHash", "hash")
	addLabeled("flexString2", "sourceCountry", "source", "country")
	add("msg", auditTruncate(string(details), cefMsgMax))
	return fmt.Sprintf("CEF:0|ZeroRay|ZeroRay|%s|%s|%s|%d|%s",
		cefHeaderEsc.Replace(version), cefHeaderEsc.Replace(class+"."+action),
		cefHeaderEsc.Replace(n.name), sev, strings.Join(ext, " ")), nil
}

func renderKV(ev map[string]any) (string, error) {
	details, err := auditJCS(ev["details"])
	if err != nil {
		return "", err
	}
	fields := [][]string{
		{"id"}, {"time"}, {"class"}, {"action"}, {"outcome"},
		{"actor", "type"}, {"actor", "id"}, {"actor", "name"}, {"actor", "idp"},
		{"source", "ip"}, {"source", "country"}, {"source", "user_agent"},
		{"target", "type"}, {"target", "id"}, {"target", "name"},
		{"session_id"}, {"request_id"}, {"component"},
	}
	var out []string
	for _, f := range fields {
		if v, ok := auditStr(ev, f...); ok {
			out = append(out, strings.Join(f, ".")+`="`+kvValueEsc.Replace(v)+`"`)
		}
	}
	out = append(out, `details="`+kvValueEsc.Replace(auditTruncate(string(details), kvDetailsMax))+`"`)
	for _, k := range []string{"prev_hash", "hash"} {
		if v, ok := auditStr(ev, k); ok {
			out = append(out, k+`="`+v+`"`)
		}
	}
	return strings.Join(out, " "), nil
}

var auditHashLine = regexp.MustCompile(`("(?:prev_hash|hash|through_hash)": ")[0-9a-f]{64}(")`)

// TestAuditExamples (FR-AUD-03, FR-AUD-04) checks that the valid audit
// examples form one hash chain in file-name order and that their CEF and
// key-value renderings match the committed vectors.
func TestAuditExamples(t *testing.T) {
	paths := filesWithExt(t, auditExamplesDir, ".json")
	var valid []string
	for _, p := range paths {
		if !strings.HasPrefix(filepath.Base(p), "invalid-") {
			valid = append(valid, p)
		}
	}
	if len(valid) == 0 {
		t.Fatal("no audit examples")
	}
	classes := map[string]bool{}
	prev := auditZeroHash
	hashByID := map[string]string{}
	for _, p := range valid {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := auditDecodeJSON(data)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if *updateAuditVectors {
			ev["prev_hash"] = prev
			if a, _ := auditStr(ev, "action"); a == "checkpoint" {
				through, _ := auditStr(ev, "details", "through_event_id")
				ev["details"].(map[string]any)["through_hash"] = hashByID[through]
			}
			h, err := auditHash(ev)
			if err != nil {
				t.Fatal(err)
			}
			repl := map[string]string{"prev_hash": prev, "hash": h}
			if d, ok := ev["details"].(map[string]any); ok {
				if th, ok := d["through_hash"].(string); ok {
					repl["through_hash"] = th
				}
			}
			data = auditHashLine.ReplaceAllFunc(data, func(m []byte) []byte {
				key := string(m[1 : bytes.IndexByte(m[1:], '"')+1])
				return []byte(`"` + key + `": "` + repl[key] + `"`)
			})
			if err := os.WriteFile(p, data, 0o644); err != nil {
				t.Fatal(err)
			}
			if ev, err = auditDecodeJSON(data); err != nil {
				t.Fatal(err)
			}
		}
		c, _ := auditStr(ev, "class")
		classes[c] = true
		gotPrev, _ := auditStr(ev, "prev_hash")
		if gotPrev != prev {
			t.Errorf("%s: prev_hash %s, want %s", p, gotPrev, prev)
		}
		want, err := auditHash(ev)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		got, _ := auditStr(ev, "hash")
		if got != want {
			t.Errorf("%s: hash %s, want %s (run with -args -update-audit-vectors)", p, got, want)
		}
		id, _ := auditStr(ev, "id")
		hashByID[id] = got
		if a, _ := auditStr(ev, "action"); a == "checkpoint" {
			through, _ := auditStr(ev, "details", "through_event_id")
			th, _ := auditStr(ev, "details", "through_hash")
			if hashByID[through] != th {
				t.Errorf("%s: checkpoint through_hash does not match event %s", p, through)
			}
		}
		prev = got

		cef, err := renderCEF(ev, auditVectorVer)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		kv, err := renderKV(ev)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		base := strings.TrimSuffix(filepath.Base(p), ".json")
		for ext, body := range map[string]string{".cef": cef, ".kv": kv} {
			vp := filepath.Join(auditExportDir, base+ext)
			if *updateAuditVectors {
				if err := os.MkdirAll(auditExportDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(vp, []byte(body+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			stored, err := os.ReadFile(vp)
			if err != nil {
				t.Errorf("%v (run with -args -update-audit-vectors)", err)
				continue
			}
			if string(stored) != body+"\n" {
				t.Errorf("%s does not match the rendering of %s", vp, p)
			}
		}
	}
	for _, c := range []string{"access", "auth", "admin", "system"} {
		if !classes[c] {
			t.Errorf("no example for audit class %s", c)
		}
	}
	for k, n := range auditNames {
		if n.success < 0 || n.success > 10 || n.failure < 0 || n.failure > 10 {
			t.Errorf("%s: severity out of range", k)
		}
	}
}

// TestAuditNameTableMatchesSchema keeps the CEF name table and the schema's
// action enumerations identical (FR-AUD-04).
func TestAuditNameTableMatchesSchema(t *testing.T) {
	data, err := os.ReadFile("schema/audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		AllOf []struct {
			If struct {
				Properties struct {
					Class struct {
						Const string `json:"const"`
					} `json:"class"`
					Action *json.RawMessage `json:"action"`
				} `json:"properties"`
			} `json:"if"`
			Then struct {
				Properties struct {
					Action struct {
						Enum []string `json:"enum"`
					} `json:"action"`
				} `json:"properties"`
			} `json:"then"`
		} `json:"allOf"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	inSchema := map[string]bool{}
	for _, a := range s.AllOf {
		if a.If.Properties.Class.Const == "" || a.If.Properties.Action != nil {
			continue
		}
		for _, act := range a.Then.Properties.Action.Enum {
			inSchema[a.If.Properties.Class.Const+"."+act] = true
		}
	}
	for k := range inSchema {
		if _, ok := auditNames[k]; !ok {
			t.Errorf("%s is in the schema but not in the CEF table", k)
		}
	}
	for k := range auditNames {
		if !inSchema[k] {
			t.Errorf("%s is in the CEF table but not in the schema", k)
		}
	}
}
