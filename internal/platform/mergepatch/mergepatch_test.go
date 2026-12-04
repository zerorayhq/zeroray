package mergepatch

import (
	"encoding/json"
	"testing"

	"github.com/oapi-codegen/nullable"
)

type patch struct {
	Name nullable.Nullable[string] `json:"name,omitempty"`
}

func decode(t *testing.T, in string) patch {
	t.Helper()
	var p patch
	if err := json.Unmarshal([]byte(in), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestPtrAndValue_FR_ADM_06 covers the three states of a merge patch member
// (RFC 7396, issue #190): absent keeps, null clears, a value replaces.
func TestPtrAndValue_FR_ADM_06(t *testing.T) {
	cases := []struct {
		in        string
		wantPtr   *string
		wantValue string
	}{
		{in: `{}`, wantPtr: new("old"), wantValue: "old"},
		{in: `{"name":null}`, wantPtr: nil, wantValue: ""},
		{in: `{"name":"new"}`, wantPtr: new("new"), wantValue: "new"},
		{in: `{"name":""}`, wantPtr: new(""), wantValue: ""},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			p := decode(t, c.in)
			ptr := new("old")
			Ptr(&ptr, p.Name)
			if (ptr == nil) != (c.wantPtr == nil) || ptr != nil && *ptr != *c.wantPtr {
				t.Errorf("Ptr: got %v, want %v", ptr, c.wantPtr)
			}
			v := "old"
			Value(&v, p.Name)
			if v != c.wantValue {
				t.Errorf("Value: got %q, want %q", v, c.wantValue)
			}
			if g := Get(p.Name); c.in == `{"name":"new"}` && (g == nil || *g != "new") || c.in != `{"name":"new"}` && c.in != `{"name":""}` && g != nil {
				t.Errorf("Get: got %v", g)
			}
		})
	}
}

// TestUnsetMemberIsNotSent_FR_ADM_06: a Go client that leaves a member unset
// never sends it, so it cannot clear a value by accident.
func TestUnsetMemberIsNotSent_FR_ADM_06(t *testing.T) {
	out, err := json.Marshal(patch{})
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{}` {
		t.Fatalf("got %s", out)
	}
	var p patch
	p.Name.SetNull()
	if out, _ = json.Marshal(p); string(out) != `{"name":null}` {
		t.Fatalf("got %s", out)
	}
}
