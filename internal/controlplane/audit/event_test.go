package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

const examplesDir = "../../../api/schema/examples/audit-event"

// example is one IF-8 example file.
type example struct {
	name string
	raw  []byte
	ev   map[string]any
}

// exampleDirs are the IF-8 example directories in chain order. The
// time-limited access examples (ADR-0069 "Contract files") live in a
// subdirectory and continue the chain of the top-level examples.
var exampleDirs = []string{examplesDir, filepath.Join(examplesDir, "temporary-access")}

// chainExamples returns the valid examples in file-name order, directory by
// directory; together they form one hash chain from ZeroHash
// (api/spec/audit-cef-mapping.md).
func chainExamples(t *testing.T) []example {
	t.Helper()
	var files []string
	for _, dir := range exampleDirs {
		f, err := filepath.Glob(filepath.Join(dir, "[0-9]*.json"))
		if err != nil || len(f) == 0 {
			t.Fatalf("no audit examples in %s: %v", dir, err)
		}
		sort.Strings(f)
		files = append(files, f...)
	}
	var out []example
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := decodeObject(raw)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out = append(out, example{name: filepath.Base(f), raw: raw, ev: ev})
	}
	return out
}

// emitted returns the example as an emitter sends it: without prev_hash
// and hash.
func (e example) emitted(t *testing.T) []byte {
	t.Helper()
	m := map[string]any{}
	for k, v := range e.ev {
		if k != "prev_hash" && k != "hash" {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestChainVectors covers FR-AUD-03: canonicalization and chain hashing
// reproduce the hashes of the IF-8 test vectors, including the ADR-0069
// access request and temporary grant events that continue the chain.
func TestChainVectors(t *testing.T) {
	prev := ZeroHash
	for _, ex := range chainExamples(t) {
		ev, err := parseEmitted(ex.emitted(t))
		if err != nil {
			t.Fatalf("%s: %v", ex.name, err)
		}
		row, hash, err := chainRow(ev, prev)
		if err != nil {
			t.Fatalf("%s: %v", ex.name, err)
		}
		if ex.ev["prev_hash"] != prev || ex.ev["hash"] != hash {
			t.Fatalf("%s: chain mismatch: prev %s hash %s, vector prev %v hash %v", ex.name, prev, hash, ex.ev["prev_hash"], ex.ev["hash"])
		}
		canon, err := canonicalJSON(ex.ev)
		if err != nil {
			t.Fatal(err)
		}
		if got := row[len(row)-1].(string); got != string(canon) {
			t.Fatalf("%s: stored form differs from the canonical vector", ex.name)
		}
		if _, reason, ok := checkLink(string(canon), prev, hash, prev); !ok {
			t.Fatalf("%s: checkLink: %s", ex.name, reason)
		}
		prev = hash
	}
}

// TestCanonicalJSON covers FR-AUD-03: RFC 8785 canonicalization and the
// refusal of input that has no single canonical form.
func TestCanonicalJSON(t *testing.T) {
	cases := map[string]string{
		`{"b":1,"a":[true,null,"x"]}`:         `{"a":[true,null,"x"],"b":1}`,
		`{"n":1.0,"m":1e2,"k":-0}`:            `{"k":0,"m":100,"n":1}`,
		`{"s":"tab\tnl\nq\"bs\\ctl\u0001é€"}`: `{"s":"tab\tnl\nq\"bs\\ctl\u0001é€"}`,
		`{"€":1,"😀":2,"z":3}`:                 `{"z":3,"€":1,"😀":2}`,
		`{"slash":"a/b","lt":"<>&","u":"é"}`:  `{"lt":"<>&","slash":"a/b","u":"é"}`,
	}
	for in, want := range cases {
		m, err := decodeObject([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		got, err := canonicalJSON(m)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if string(got) != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
	for _, in := range []string{`{"a":1,"a":2}`, `{"a":1} {}`, `[1]`, `{"a":1.5}`, `{"a":9007199254740992}`} {
		m, err := decodeObject([]byte(in))
		if err == nil {
			_, err = canonicalJSON(m)
		}
		if err == nil {
			t.Errorf("%s: accepted", in)
		}
	}
}

// TestInvalidExamplesRejected covers FR-AUD-01 (and FR-POL-09, FR-POL-10 for
// the ADR-0069 examples): every invalid IF-8 example is rejected before it
// reaches the store, and every valid one passes.
func TestInvalidExamplesRejected(t *testing.T) {
	for _, ex := range chainExamples(t) {
		if _, err := parseEmitted(ex.emitted(t)); err != nil {
			t.Errorf("%s: %v", ex.name, err)
		}
	}
	var files []string
	for _, dir := range exampleDirs {
		f, _ := filepath.Glob(filepath.Join(dir, "invalid-*.json"))
		if len(f) == 0 {
			t.Fatalf("no invalid examples in %s", dir)
		}
		files = append(files, f...)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		// Strip the chain members so that each example fails for its own
		// defect, except the one whose defect is a chain member.
		if !strings.Contains(f, "hash") {
			ev, err := decodeObject(raw)
			if err != nil {
				t.Fatal(err)
			}
			raw = example{ev: ev}.emitted(t)
		}
		_, err = parseEmitted(raw)
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("%s: got %v, want a ValidationError", filepath.Base(f), err)
		}
	}
	// The unknown-field example names the member, not its value.
	raw, _ := os.ReadFile(filepath.Join(examplesDir, "invalid-unknown-field.json"))
	ev, err := decodeObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = parseEmitted(example{ev: ev}.emitted(t))
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("unknown field: %v", err)
	}
}

// TestEmitterMustNotSetChainFields covers FR-AUD-03: only the store sets
// prev_hash and hash.
func TestEmitterMustNotSetChainFields(t *testing.T) {
	ex := chainExamples(t)[0]
	_, err := parseEmitted(ex.raw) // still carries prev_hash and hash
	if err == nil || !strings.Contains(err.Error(), "set by the audit store") {
		t.Fatalf("got %v", err)
	}
}

// TestEventMembersMatchSchema covers FR-AUD-01 and the WS9 acceptance
// criterion "an unknown field fails the build": the Go Event type and the
// IF-8 schema have exactly the same members.
func TestEventMembersMatchSchema(t *testing.T) {
	raw, err := os.ReadFile("../../../api/schema/audit-event.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]any `json:"properties"`
		Defs       map[string]struct {
			Properties map[string]any `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	check := func(name string, typ reflect.Type, props map[string]any, skip ...string) {
		var want []string
		for k := range props {
			if !slices.Contains(skip, k) {
				want = append(want, k)
			}
		}
		var got []string
		for f := range typ.Fields() {
			got = append(got, strings.Split(f.Tag.Get("json"), ",")[0])
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s members %v, schema %v", name, got, want)
		}
	}
	check("Event", reflect.TypeFor[Event](), s.Properties, "prev_hash", "hash")
	check("Actor", reflect.TypeFor[Actor](), s.Defs["actor"].Properties)
	check("Source", reflect.TypeFor[Source](), s.Defs["source"].Properties)
	check("Target", reflect.TypeFor[Target](), s.Defs["target"].Properties)
}

// TestEventRecord covers FR-AUD-01: emitters get IF-8 JSON and learn about
// malformed events in their own tests.
func TestEventRecord(t *testing.T) {
	e := Event{
		ID:        NewEventID(),
		Time:      time.Date(2026, 11, 23, 10, 0, 0, 300_000_000, time.FixedZone("CET", 3600)),
		Class:     ClassAccess,
		Action:    "deny",
		Outcome:   OutcomeFailure,
		Actor:     Actor{Type: "user", ID: "0193a6f0-0000-7000-8000-00000000e001"},
		Target:    &Target{Type: "application", ID: "0193a6f0-0000-7000-8000-00000000a001", Name: "crm.example.test"},
		Component: ComponentControlPlane,
		Details:   map[string]any{"decision_id": NewEventID(), "reason": "policy_denied", "policy_version": 3},
	}
	r, err := e.Record()
	if err != nil {
		t.Fatal(err)
	}
	if r.GetEventId() != e.ID || !strings.Contains(string(r.GetEventJson()), `"time":"2026-11-23T09:00:00.300Z"`) {
		t.Fatalf("record %s", r.GetEventJson())
	}
	// A deny without its reason is refused at the emitter.
	delete(e.Details, "reason")
	if _, err := e.Record(); err == nil {
		t.Fatal("deny without reason accepted")
	}
	// Non-integer numbers are not allowed in details.
	e.Details = map[string]any{"decision_id": NewEventID(), "reason": "policy_denied", "ratio": 0.5}
	if _, err := e.Record(); err == nil {
		t.Fatal("float accepted")
	}
}

// TestNewEventID covers FR-AUD-01: event IDs are UUIDv7 as IF-8 requires.
func TestNewEventID(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		id := NewEventID()
		if seen[id] {
			t.Fatal("duplicate ID")
		}
		seen[id] = true
		if len(id) != 36 || id[14] != '7' || !strings.ContainsRune("89ab", rune(id[19])) {
			t.Fatalf("not a UUIDv7: %s", id)
		}
	}
}

// TestUnstorableEventsRejected covers FR-AUD-01: input that would pass the
// schema but that the store cannot keep unchanged is a ValidationError, so
// it becomes a rejection instead of failing the whole batch.
func TestUnstorableEventsRejected(t *testing.T) {
	base := string(chainExamples(t)[1].emitted(t)) // access.deny
	cases := map[string]string{
		"leap second":          strings.Replace(base, `"time":"2026-11-23T10:00:05.004Z"`, `"time":"2026-12-31T23:59:60.000Z"`, 1),
		"NUL in actor name":    strings.Replace(base, `"type":"user"`, `"type":"user","name":"a\u0000b"`, 1),
		"NUL in a member name": strings.Replace(base, `"reason":`, `"x\u0000":1,"reason":`, 1),
		"invalid UTF-8":        strings.Replace(base, `"reason":`, "\"x\xff\":1,\"reason\":", 1),
		"lone high surrogate":  strings.Replace(base, `"reason":`, `"x":"\ud800","reason":`, 1),
		"lone low surrogate":   strings.Replace(base, `"reason":`, `"x":"\udc00","reason":`, 1),
		"unpaired high":        strings.Replace(base, `"reason":`, `"x":"\ud800\u0041","reason":`, 1),
		"too deep":             strings.Replace(base, `"reason":`, `"x":`+strings.Repeat("[", MaxDepth+1)+strings.Repeat("]", MaxDepth+1)+`,"reason":`, 1),
		"too large":            strings.Replace(base, `"reason":`, `"x":"`+strings.Repeat("a", MaxEventSize)+`","reason":`, 1),
	}
	for name, in := range cases {
		if in == base {
			t.Fatalf("%s: case did not change the event", name)
		}
		_, err := parseEmitted([]byte(in))
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("%s: got %v, want a ValidationError", name, err)
		}
	}
	ok := map[string]string{
		"surrogate pair":       strings.Replace(base, `"reason":`, `"x":"\ud83d\ude00","reason":`, 1),
		"escaped backslash":    strings.Replace(base, `"reason":`, `"x":"\\ud800","reason":`, 1),
		"nesting within limit": strings.Replace(base, `"reason":`, `"x":`+strings.Repeat("[", MaxDepth-2)+strings.Repeat("]", MaxDepth-2)+`,"reason":`, 1),
	}
	for name, in := range ok {
		if _, err := parseEmitted([]byte(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
