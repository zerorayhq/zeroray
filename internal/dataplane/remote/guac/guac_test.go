package guac

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// IF-7 section 2: lengths count code points, not bytes.
func TestEncodeCountsCodePoints(t *testing.T) {
	got := New("name", "Grüße", "").String()
	if want := "4.name,5.Grüße,0.;"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestParseMessage(t *testing.T) {
	ins, err := ParseMessage([]byte("4.size,4.1280,3.720;3.key,5.65307,1.1;0.,4.ping,3.123;"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(ins) != 3 || ins[0].Opcode != "size" || ins[0].Arg(1) != "720" || ins[1].Arg(0) != "65307" || ins[2].Opcode != "" || ins[2].Arg(0) != "ping" {
		t.Fatalf("unexpected parse: %+v", ins)
	}
	if string(ins[1].Raw) != "3.key,5.65307,1.1;" {
		t.Fatalf("raw = %q", ins[1].Raw)
	}
}

func TestParseMessageRejects(t *testing.T) {
	for name, msg := range map[string]string{
		"empty":          "",
		"no terminator":  "4.size,4.1280",
		"bad length":     "x.size;",
		"short value":    "9.size;",
		"split":          "4.size,4.1280,3.720;3.key",
		"bad separator":  "4.size:4.1280;",
		"invalid utf8":   "1.\xff;",
		"huge length":    "9999999999.a;",
		"missing dot":    "4size;",
		"trailing bytes": "4.sync,1.1;x",
	} {
		if _, err := ParseMessage([]byte(msg), 0); err == nil {
			t.Errorf("%s: accepted %q", name, msg)
		}
	}
}

// IF-7 section 2: one browser instruction is at most 8192 bytes.
func TestParseMessageLimit(t *testing.T) {
	big := New("blob", "1", strings.Repeat("A", 9000)).Encode()
	if _, err := ParseMessage(big, 8192); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if _, err := ParseMessage(big, 0); err != nil {
		t.Fatal(err)
	}
}

// The IF-3 stream may split instructions at any byte, also inside UTF-8.
func TestReaderOneByteAtATime(t *testing.T) {
	src := New("name", "Grüße 🌍").String() + New("sync", "42").String()
	r := NewReader(iotest.OneByteReader(strings.NewReader(src)), 0)
	a, err := r.Read()
	if err != nil || a.Opcode != "name" || a.Arg(0) != "Grüße 🌍" {
		t.Fatalf("first = %+v, %v", a, err)
	}
	b, err := r.Read()
	if err != nil || b.Opcode != "sync" || string(b.Raw) != "4.sync,2.42;" {
		t.Fatalf("second = %+v, %v", b, err)
	}
	if _, err := r.Read(); !errors.Is(err, io.EOF) {
		t.Fatalf("end = %v", err)
	}
}

func TestReaderErrors(t *testing.T) {
	if _, err := NewReader(strings.NewReader("4.sync,2.4"), 0).Read(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated: %v", err)
	}
	if _, err := NewReader(strings.NewReader("4.sync,2.42:"), 0).Read(); !errors.Is(err, ErrSyntax) {
		t.Fatalf("syntax: %v", err)
	}
	if _, err := NewReader(strings.NewReader(New("img", strings.Repeat("x", 100)).String()), 50).Read(); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("limit: %v", err)
	}
}

func TestWriter(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf).Write(New("nop"), Instruction{Opcode: "sync", Args: []string{"1"}}); err != nil {
		t.Fatal(err)
	}
	if buf.String() != "3.nop;4.sync,1.1;" {
		t.Fatalf("got %q", buf.String())
	}
}

func FuzzParseMessage(f *testing.F) {
	f.Add([]byte("4.size,4.1280,3.720;"))
	f.Add([]byte("0.,4.ping,1.1;"))
	f.Fuzz(func(t *testing.T, b []byte) {
		ins, err := ParseMessage(b, 8192)
		if err != nil {
			return
		}
		var re []byte
		for _, in := range ins {
			re = append(re, in.Encode()...)
		}
		if !bytes.Equal(re, b) {
			t.Fatalf("re-encoding differs: %q vs %q", re, b)
		}
	})
}
