package main

import (
	"reflect"
	"testing"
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
