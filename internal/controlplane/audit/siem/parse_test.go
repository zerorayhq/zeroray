package siem

import (
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

// cefRecord is the result of parseCEF, a reference parser written from the
// ArcSight CEF format description independently of FormatCEF.
type cefRecord struct {
	header []string // version, vendor, product, device version, signature, name, severity
	ext    map[string]string
}

var cefKey = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func parseCEF(line string) (cefRecord, error) {
	if !strings.HasPrefix(line, "CEF:") {
		return cefRecord{}, errors.New("no CEF: prefix")
	}
	rest := line[4:]
	var rec cefRecord
	var cur strings.Builder
	i := 0
	for len(rec.header) < 7 {
		if i >= len(rest) {
			return rec, errors.New("short header")
		}
		c := rest[i]
		switch {
		case c == '\\' && i+1 < len(rest) && (rest[i+1] == '\\' || rest[i+1] == '|'):
			cur.WriteByte(rest[i+1])
			i += 2
		case c == '\\':
			return rec, errors.New("bad header escape")
		case c == '|':
			rec.header = append(rec.header, cur.String())
			cur.Reset()
			i++
		default:
			cur.WriteByte(c)
			i++
		}
	}
	rec.ext = map[string]string{}
	ext := rest[i:]
	// Split into key=value pairs: a key starts after a space and ends at
	// the first unescaped '='.
	type pos struct{ keyStart, eq int }
	var keys []pos
	for j := 0; j < len(ext); j++ {
		if ext[j] == '\\' {
			j++
			continue
		}
		if ext[j] != '=' {
			continue
		}
		k := strings.LastIndexByte(ext[:j], ' ') + 1
		if !cefKey.MatchString(ext[k:j]) {
			return rec, errors.New("unescaped '=' in a value")
		}
		keys = append(keys, pos{k, j})
	}
	for n, p := range keys {
		end := len(ext)
		if n+1 < len(keys) {
			end = keys[n+1].keyStart - 1
		}
		raw := ext[p.eq+1 : end]
		var v strings.Builder
		for j := 0; j < len(raw); j++ {
			if raw[j] != '\\' {
				v.WriteByte(raw[j])
				continue
			}
			if j+1 >= len(raw) {
				return rec, errors.New("dangling escape")
			}
			j++
			switch raw[j] {
			case '\\', '=':
				v.WriteByte(raw[j])
			case 'n':
				v.WriteByte('\n')
			case 'r':
				v.WriteByte('\r')
			default:
				return rec, errors.New("bad extension escape")
			}
		}
		key := ext[p.keyStart:p.eq]
		if _, dup := rec.ext[key]; dup {
			return rec, errors.New("duplicate key " + key)
		}
		rec.ext[key] = v.String()
	}
	return rec, nil
}

// parseKV is a Splunk-style extractor for key="value" pairs with
// backslash escapes.
func parseKV(line string) (map[string]string, error) {
	out := map[string]string{}
	i := 0
	for i < len(line) {
		eq := strings.Index(line[i:], `="`)
		if eq < 0 {
			return nil, errors.New("no key")
		}
		key := line[i : i+eq]
		if !regexp.MustCompile(`^[a-z_.]+$`).MatchString(key) {
			return nil, errors.New("bad key " + key)
		}
		j := i + eq + 2
		var v strings.Builder
		for ; j < len(line) && line[j] != '"'; j++ {
			if line[j] == '\\' && j+1 < len(line) {
				j++
				switch line[j] {
				case 'n':
					v.WriteByte('\n')
				case 'r':
					v.WriteByte('\r')
				case 't':
					v.WriteByte('\t')
				default:
					v.WriteByte(line[j])
				}
				continue
			}
			v.WriteByte(line[j])
		}
		if j >= len(line) {
			return nil, errors.New("unterminated value")
		}
		out[key] = v.String()
		i = j + 1
		if i < len(line) {
			if line[i] != ' ' {
				return nil, errors.New("no separator")
			}
			i++
		}
	}
	return out, nil
}

func checkParsed(t *testing.T, ev map[string]any) {
	t.Helper()
	cef, err := FormatCEF(ev, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := parseCEF(cef)
	if err != nil {
		t.Fatalf("CEF does not parse: %v\n%s", err, cef)
	}
	sig, _ := str(ev, "class")
	act, _ := str(ev, "action")
	if rec.header[0] != "0" || rec.header[1] != "ZeroRay" || rec.header[4] != sig+"."+act {
		t.Errorf("header %q", rec.header)
	}
	details, _ := audit.CanonicalJSON(ev["details"])
	for key, path := range map[string][]string{
		"externalId": {"id"}, "cat": {"class"}, "act": {"action"}, "suid": {"actor", "id"},
		"suser": {"actor", "name"}, "src": {"source", "ip"}, "requestClientApplication": {"source", "user_agent"},
		"cs1": {"session_id"}, "flexString1": {"hash"},
	} {
		want, ok := str(ev, path...)
		if got, has := rec.ext[key]; ok != has || got != want {
			t.Errorf("CEF %s = %q, want %q", key, got, want)
		}
	}
	if len([]rune(string(details))) <= cefMsgMax && rec.ext["msg"] != string(details) {
		t.Errorf("CEF msg = %q, want %q", rec.ext["msg"], details)
	}

	kv, err := FormatKV(ev)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := parseKV(kv)
	if err != nil {
		t.Fatalf("KV does not parse: %v\n%s", err, kv)
	}
	for _, f := range kvFields {
		want, ok := str(ev, f...)
		if got, has := fields[strings.Join(f, ".")]; ok != has || got != want {
			t.Errorf("KV %s = %q, want %q", strings.Join(f, "."), got, want)
		}
	}
	if fields["details"] != string(details) {
		t.Errorf("KV details = %q, want %q", fields["details"], details)
	}
	if h, _ := str(ev, "hash"); fields["hash"] != h {
		t.Errorf("KV hash = %q", fields["hash"])
	}
}

// TestCEFParsesWithReferenceParser_FR_AUD_04_FR_AUD_05 covers the WS9
// acceptance criterion: CEF output parses with a reference parser, and the
// structured output yields every field to a Splunk-style extractor. It runs
// on every IF-8 example, including the access request and temporary grant
// examples (FR-AUD-05), and on events with hostile values.
func TestCEFParsesWithReferenceParser_FR_AUD_04_FR_AUD_05(t *testing.T) {
	for _, f := range examples(t) {
		t.Run(filepath.Base(f), func(t *testing.T) { checkParsed(t, decode(t, f)) })
	}
	t.Run("hostile-values", func(t *testing.T) {
		ev := decode(t, filepath.Join(examplesDir, "01-access-allow.json"))
		ev["actor"].(map[string]any)["name"] = `eve=admin act=deny | "x" \ y` + "\nz\r"
		ev["source"].(map[string]any)["user_agent"] = `UA with spaces key=value \= \\ "quoted"` + "\t"
		ev["details"].(map[string]any)["note"] = `a=b c="d" \ | ` + "\n"
		checkParsed(t, ev)
	})
}
