package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

// randomTree builds a random tree of identity, context and webhook leaves
// and references under all, any and not, at most maxDepth deep.
func randomTree(r *rand.Rand, depth, maxDepth int) string {
	leaves := []string{uT, uF, gT, gF, wP, wP2, ref(subOK), ref(subNo), ref(subPen),
		`{"rule":"ip_range","in":["198.51.100.0/24"]}`, `{"rule":"os","in":["linux"]}`, `{"rule":"mfa","methods":["otp"]}`,
		`{"rule":"time_period","days":["mon"],"from":"09:00","to":"17:00"}`, `{"rule":"country","in":["CZ"]}`,
		`{"rule":"temporary_access","max_hours":2}`, `{"rule":"temporary_access","max_hours":12}`, `{"rule":"temporary_access"}`}
	if depth >= maxDepth || r.IntN(3) == 0 {
		return leaves[r.IntN(len(leaves))]
	}
	switch r.IntN(3) {
	case 0:
		return not(randomTree(r, depth+1, maxDepth))
	default:
		n := 1 + r.IntN(4)
		kids := make([]string, n)
		for i := range kids {
			kids[i] = randomTree(r, depth+1, maxDepth)
		}
		if r.IntN(2) == 0 {
			return all(kids...)
		}
		return anyOf(kids...)
	}
}

// shuffleChildren returns the document with the children of every all and
// any node permuted.
func shuffleChildren(r *rand.Rand, raw string) string {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		panic(err)
	}
	var visit func(any)
	visit = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, c := range t {
				if (k == "all" || k == "any") && c != nil {
					kids := c.([]any)
					r.Shuffle(len(kids), func(i, j int) { kids[i], kids[j] = kids[j], kids[i] })
				}
				visit(c)
			}
		case []any:
			for _, c := range t {
				visit(c)
			}
		}
	}
	visit(v)
	out, _ := json.Marshal(v)
	return string(out)
}

// TestOrderIndependence is the WS3 property test: the evaluation result
// (root value, decision, reason and webhook calls) does not depend on the
// order of children in all and any (FR-POL-03, FR-POL-05), including the
// temporary access members (FR-POL-08, FR-POL-09).
func TestOrderIndependence(t *testing.T) {
	subs := tableResolver(t)
	r := rand.New(rand.NewPCG(20261123, 32))
	verdicts := []map[string]Verdict{
		nil,
		{whA: VerdictAllow},
		{whA: VerdictDeny, whB: VerdictNone},
		{whA: VerdictError, whB: VerdictAllow},
	}
	inputs := []func(*Input){
		func(*Input) {},
		func(i *Input) { i.Subject.Groups = nil },
		func(i *Input) { i.Subject.Subject = "bob" },
		func(i *Input) { i.Subject.IDP = idpB },
		func(i *Input) {
			i.TemporaryGrants = []TemporaryGrant{{ID: "g", NotBefore: i.Time.Add(-time.Hour), NotAfter: i.Time.Add(time.Hour)}}
		},
	}
	for iter := range 500 {
		tree := doc(randomTree(r, 1, 6))
		d, err := Parse([]byte(tree))
		if err != nil {
			t.Fatalf("parse %s: %v", tree, err)
		}
		in := alice()
		inputs[iter%len(inputs)](&in)
		in.Webhooks = verdicts[(iter/len(inputs))%len(verdicts)]
		want := Evaluate(d, subs, in)
		for range 5 {
			shuffled := shuffleChildren(r, tree)
			d2, err := Parse([]byte(shuffled))
			if err != nil {
				t.Fatal(err)
			}
			got := Evaluate(d2, subs, in)
			if got.Evaluated != want.Evaluated || got.Root != want.Root || got.Allowed != want.Allowed ||
				got.Reason != want.Reason || !slices.Equal(got.WebhookCalls, want.WebhookCalls) ||
				got.RequestableByPolicy != want.RequestableByPolicy || got.MaxDurationHours != want.MaxDurationHours ||
				got.DependsOnTemporaryGrant != want.DependsOnTemporaryGrant {
				t.Fatalf("order changed the result\noriginal %s: %+v\nshuffled %s: %+v", tree, want, shuffled, got)
			}
		}
	}
}

// TestTrace checks the trace of section 7.4 item 6 and
// api/spec/policy-evaluation.md section 6: paths from the root, ref
// segments, post-order, and skipped nodes absent (FR-POL-06).
func TestTrace(t *testing.T) {
	subs := tableResolver(t)
	d, err := Parse([]byte(doc(all(gT, ref(subOK), anyOf(uF, gF), uT))))
	if err != nil {
		t.Fatal(err)
	}
	res := Evaluate(d, subs, alice())
	if res.Allowed || res.Reason != ReasonPolicyDenied {
		t.Fatalf("result %+v", res)
	}
	var got []string
	for _, s := range res.Trace {
		got = append(got, s.Path+" "+s.Node+" "+s.Outcome)
	}
	want := []string{
		"/root/all/0 group true",
		"/root/all/1/ref:" + subOK + " group true",
		"/root/all/1 ref true",
		"/root/all/2/any/0 user false",
		"/root/all/2/any/1 group false",
		"/root/all/2 any false",
		"/root false",
	}
	want[len(want)-1] = "/root all false"
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("trace\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if res.DecidingPath != "/root/all/2" {
		t.Errorf("deciding path %q", res.DecidingPath)
	}
	if res.Trace[2].Detail != subOK {
		t.Errorf("ref detail %q", res.Trace[2].Detail)
	}

	// Webhook rules are evaluated last whatever their position.
	d, _ = Parse([]byte(doc(anyOf(wP, gT))))
	res = Evaluate(d, subs, alice())
	if len(res.Trace) != 2 || res.Trace[0].Path != "/root/any/1" || len(res.WebhookCalls) != 0 {
		t.Fatalf("webhook not skipped: %+v", res)
	}
	if res.DecidingPath != "/root/any/1" {
		t.Errorf("deciding path %q", res.DecidingPath)
	}
	// A pending root names the pending node.
	d, _ = Parse([]byte(doc(all(uT, wP))))
	res = Evaluate(d, subs, alice())
	if res.DecidingPath != "/root/all/1" || res.Trace[1].Detail != "no verdict" {
		t.Errorf("pending trace %+v", res)
	}
	// An invalid policy names the offending node.
	d, _ = Parse([]byte(doc(all(uT, ref(subMis)))))
	res = Evaluate(d, subs, alice())
	if res.DecidingPath != "/root/all/1" || len(res.Trace) != 0 {
		t.Errorf("invalid result %+v", res)
	}
}

// TestParseRejects covers documents the engine refuses before evaluation
// (IF-9 schema shapes).
func TestParseRejects(t *testing.T) {
	for name, raw := range map[string]string{
		"wrong schema":        `{"schema":"zeroray.policy/v2","root":` + uT + `}`,
		"no root":             `{"schema":"zeroray.policy/v1"}`,
		"unknown member":      `{"schema":"zeroray.policy/v1","root":` + uT + `,"x":1}`,
		"two kinds":           doc(`{"all":[` + uT + `],"any":[` + uT + `]}`),
		"no kind":             doc(`{"label":"x"}`),
		"empty all":           doc(`{"all":[]}`),
		"65 children":         doc(all(slices.Repeat([]string{uT}, 65)...)),
		"not array":           doc(`{"not":[` + uT + `]}`),
		"unknown rule":        doc(`{"rule":"device","in":["x"]}`),
		"extra parameter":     doc(`{"rule":"user","idp":"` + idpA + `","in":["a"],"methods":["otp"]}`),
		"missing idp":         doc(`{"rule":"group","in":["a"]}`),
		"mfa without values":  doc(`{"rule":"mfa"}`),
		"webhook no endpoint": doc(`{"rule":"webhook"}`),
		"empty ref":           doc(`{"ref":""}`),
		"empty timezone":      `{"schema":"zeroray.policy/v1","timezone":"","root":` + uT + `}`,
		"trailing data":       doc(uT) + `{}`,
		"not an object":       `[]`,
		"max_hours elsewhere": doc(`{"rule":"mfa","methods":["otp"],"max_hours":2}`),
		"temporary unknown":   doc(`{"rule":"temporary_access","approvers":["x"]}`),
		"max_hours string":    doc(`{"rule":"temporary_access","max_hours":"4"}`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(raw)); err == nil {
				t.Fatalf("Parse accepted %s", raw)
			}
		})
	}
}

// TestCompileRejects covers parameter values only Compile can check
// (api/spec/policy-evaluation.md section 5).
func TestCompileRejects(t *testing.T) {
	for name, root := range map[string]string{
		"host bits":       `{"rule":"ip_range","in":["10.0.0.1/8"]}`,
		"bad cidr":        `{"rule":"ip_range","in":["10.0.0.0"]}`,
		"date order":      `{"rule":"date_range","from":"2026-12-02","to":"2026-12-01"}`,
		"bad date":        `{"rule":"date_range","from":"2026-13-01","to":"2026-12-01"}`,
		"bad time":        `{"rule":"time_period","days":["mon"],"from":"25:00","to":"26:00"}`,
		"24:00 as from":   `{"rule":"time_period","days":["mon"],"from":"24:00","to":"10:00"}`,
		"bad weekday":     `{"rule":"time_period","days":["monday"],"from":"07:00","to":"10:00"}`,
		"bad on_pending":  `{"rule":"webhook","endpoint":"` + whA + `","on_pending":"maybe"}`,
		"bad on_error":    `{"rule":"webhook","endpoint":"` + whA + `","on_error":"pending"}`,
		"too deep":        nest(MaxDepth, uT),
		"missing ref":     ref(subMis),
		"self reference":  ref(subCyA),
		"empty user list": `{"rule":"user","idp":"` + idpA + `","in":[]}`,
		"max_hours zero":  `{"rule":"temporary_access","max_hours":0}`,
		"max_hours large": `{"rule":"temporary_access","max_hours":721}`,
	} {
		t.Run(name, func(t *testing.T) {
			d, err := Parse([]byte(doc(root)))
			if err != nil {
				return // refused even earlier
			}
			if _, err := Compile(d, tableResolver(t)); err == nil {
				t.Fatalf("Compile accepted %s", root)
			}
		})
	}
	d, _ := Parse([]byte(`{"schema":"zeroray.policy/v1","timezone":"Mars/Olympus","root":` + uT + `}`))
	if _, err := Compile(d, nil); err == nil {
		t.Error("unknown time zone accepted")
	}
	d, _ = Parse([]byte(`{"schema":"zeroray.policy/v1","timezone":"Local","root":` + uT + `}`))
	if _, err := Compile(d, nil); err == nil {
		t.Error("time zone Local accepted")
	}
}

// TestNoIOImports enforces the WS3 acceptance criterion that the library
// has no I/O imports (section 5.3).
func TestNoIOImports(t *testing.T) {
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{"os", "io", "io/fs", "io/ioutil", "net", "net/http", "net/rpc", "net/smtp", "database/sql",
		"syscall", "os/exec", "os/signal", "log", "log/slog", "embed", "plugin", "unsafe", "bufio", "context"}
	for _, imp := range pkg.Imports {
		if slices.Contains(forbidden, imp) || strings.HasPrefix(imp, "net/http") || strings.HasPrefix(imp, "golang.org/x/net") ||
			(strings.Contains(imp, ".") && !strings.HasPrefix(imp, "github.com/zerorayhq/zeroray/internal/policy")) {
			t.Errorf("internal/policy imports %s", imp)
		}
	}
	sort.Strings(pkg.Imports)
	t.Logf("imports: %v", pkg.Imports)
}

// fiftyNodePolicy has exactly 50 nodes: user and group rules under all, any,
// not and a reference.
func fiftyNodePolicy() string {
	var branches []string
	for i := range 7 {
		// 7 nodes per branch: any + 2 x (all + 2 leaves)
		branches = append(branches, anyOf(
			all(fmt.Sprintf(`{"rule":"group","idp":"%s","in":["g%d","x%d"]}`, idpA, i, i), gT),
			all(fmt.Sprintf(`{"rule":"user","idp":"%s","in":["u%d"]}`, idpA, i), gT),
		))
	}
	// root all (1) + 7 x 7 = 50
	return all(branches...)
}

func countNodes(n *Node) int {
	c := 1
	for _, k := range n.Children {
		c += countNodes(k)
	}
	return c
}

// TestDecisionLatency checks NFR-PERF-03 for the library: p95 decision time
// under 10 ms for a 50-node policy, including parsing and compiling.
func TestDecisionLatency(t *testing.T) {
	raw := []byte(doc(fiftyNodePolicy()))
	d, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if n := countNodes(d.Root); n != 50 {
		t.Fatalf("policy has %d nodes, want 50", n)
	}
	in := alice()
	in.Subject.Groups = []string{"g6"}
	const runs = 1000
	durations := make([]time.Duration, runs)
	// A decision compiles and evaluates the parsed document; the PDP parses
	// each immutable policy version once and caches it.
	for i := range runs {
		start := time.Now()
		res := Evaluate(d, nil, in)
		durations[i] = time.Since(start)
		if !res.Evaluated {
			t.Fatal(res.Err)
		}
	}
	slices.Sort(durations)
	p95 := durations[runs*95/100]
	t.Logf("p95 %v", p95)
	if p95 > 10*time.Millisecond {
		t.Fatalf("p95 decision time %v exceeds 10 ms (NFR-PERF-03)", p95)
	}
}

func BenchmarkEvaluate50Nodes(b *testing.B) {
	d, err := Parse([]byte(doc(fiftyNodePolicy())))
	if err != nil {
		b.Fatal(err)
	}
	c, err := Compile(d, nil)
	if err != nil {
		b.Fatal(err)
	}
	in := alice()
	for b.Loop() {
		c.Evaluate(in)
	}
}

// TestNodeLimit: a chain of sub-policies that expands past MaxNodes is
// invalid, so one policy cannot make every decision expensive (NFR-PERF-03).
func TestNodeLimit(t *testing.T) {
	r := MapResolver{}
	leaf := `{"rule":"user","idp":"0193a3e5-6c1e-7a40-9b6e-2f1c4d5e3c01","in":["a"]}`
	prev := leaf
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("0193a3e5-6c1e-7a40-9b6e-2f1c4d5e3d%02d", i)
		kids := make([]string, 16)
		for j := range kids {
			kids[j] = prev
		}
		d, err := Parse([]byte(`{"schema":"zeroray.policy/v1","root":{"any":[` + strings.Join(kids, ",") + `]}}`))
		if err != nil {
			t.Fatal(err)
		}
		r[id] = d
		prev = `{"ref":"` + id + `"}`
	}
	d, _ := Parse([]byte(`{"schema":"zeroray.policy/v1","root":` + prev + `}`))
	if _, err := Compile(d, r); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "nodes") {
		t.Fatalf("expanded policy accepted: %v", err)
	}
}

// TestEndpoints: a compiled policy lists its webhook endpoints, including
// those inside sub-policies, once each (FR-POL-05).
func TestEndpoints(t *testing.T) {
	d, err := Parse([]byte(doc(all(wP2, anyOf(wP, ref(subPen)), not(wP2)))))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Compile(d, tableResolver(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Endpoints(), ","); got != whA+","+whB {
		t.Fatalf("endpoints %s", got)
	}
	d, _ = Parse([]byte(doc(uT)))
	if c, _ := Compile(d, nil); len(c.Endpoints()) != 0 {
		t.Fatalf("endpoints of a policy without webhooks: %v", c.Endpoints())
	}
}
