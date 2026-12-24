package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// The drill's remote client speaks the IF-7 instruction syntax
// (api/spec/remote-channel.md section 2) for the recorded session of the
// single-node restore drill (FR-REC-03, NFR-OPS-02, issue #261).
func TestEncodeParse_FR_REC_03(t *testing.T) {
	cases := map[string][]string{
		"4.size,4.1024,3.768,2.96;":            {"size", "1024", "768", "96"},
		"21.zeroray-recording-ack,8.required;": {"zeroray-recording-ack", "required"},
		"0.,4.ping,3.123;":                     {"", "ping", "123"},
		"10.disconnect;":                       {"disconnect"},
		"3.äöü,1.,;":                           {"äöü", ","},
	}
	for wire, elems := range cases {
		if got := Encode(elems...); got != wire {
			t.Errorf("Encode(%q) = %q, want %q", elems, got, wire)
		}
		got, err := Parse(wire)
		if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], elems) {
			t.Errorf("Parse(%q) = %q, %v", wire, got, err)
		}
	}
	got, err := Parse("0.,36.0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73;4.sync,3.100;")
	if err != nil || len(got) != 2 || got[0][1] != "0193a3e5-6c1e-7a40-9b6e-2f1c4d5e6a73" || got[1][0] != "sync" {
		t.Errorf("two instructions in one message: %q, %v", got, err)
	}
	for _, bad := range []string{"4.size", "4.siz;", "x.a;", "4.size,4.1024", "1.a.", "5.ab;"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted a malformed message", bad)
		}
	}
}

// The drill's client answers keepalives as IF-7 section 2.1 asks and the
// remote client does: the data plane's answer to an own ping is not echoed
// (no ping loop), a ping of the data plane is echoed exactly once, and the
// answer to that echo is not echoed again (FR-REC-03, NFR-OPS-02).
func TestPings_FR_REC_03(t *testing.T) {
	var p pings
	now := time.UnixMilli(1_700_000_000_000)
	own := p.ping(now)
	if !reflect.DeepEqual(own, []string{"", "ping", "1700000000000"}) {
		t.Fatalf("ping = %q", own)
	}
	if again := p.ping(now); again[2] == own[2] {
		t.Fatalf("two pings in one millisecond share timestamp %s", own[2])
	}
	if got := p.answer(own[2]); got != nil {
		t.Errorf("the answer to an own ping was echoed: %q", got)
	}
	if got := p.answer("1700000000001"); got != nil {
		t.Errorf("the answer to the second own ping was echoed: %q", got)
	}
	server := "1699999999000"
	if got := p.answer(server); !reflect.DeepEqual(got, []string{"", "ping", server}) {
		t.Errorf("a ping of the data plane was not echoed: %q", got)
	}
	if got := p.answer(server); got != nil {
		t.Errorf("the answer to the echo was echoed again: %q", got)
	}
	// An own timestamp answered once is forgotten; seen again, it is a
	// ping of the data plane.
	if got := p.answer(own[2]); got == nil {
		t.Error("an unknown timestamp was not echoed")
	}
	// Both lists stay bounded.
	for i := range 3 * rememberMax {
		p.ping(now.Add(time.Duration(i) * time.Second))
		p.answer(strconv.Itoa(i))
	}
	if len(p.sent) > rememberMax || len(p.echoed) > rememberMax {
		t.Errorf("lists grew to %d sent, %d echoed", len(p.sent), len(p.echoed))
	}
}

// A retried login never submits a TOTP code of a period that an earlier
// run used (the drill's retries, issue #261).
func TestUntilFreshPeriod(t *testing.T) {
	now := time.Unix(30*1000+10, 0)
	if d := untilFreshPeriod(-1, now); d != 0 {
		t.Errorf("no earlier login: wait %s", d)
	}
	if d := untilFreshPeriod(999, now); d != 0 {
		t.Errorf("earlier period: wait %s", d)
	}
	if d := untilFreshPeriod(1000, now); d != 20*time.Second+200*time.Millisecond {
		t.Errorf("same period: wait %s, want 20.2s", d)
	}
	path := filepath.Join(t.TempDir(), "totp.period")
	if p := readPeriod(path); p != -1 {
		t.Errorf("missing file: period %d", p)
	}
	if err := os.WriteFile(path, []byte("1000"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := readPeriod(path); p != 1000 {
		t.Errorf("period %d, want 1000", p)
	}
}
