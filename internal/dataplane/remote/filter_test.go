package remote

import (
	"testing"

	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

func ins(op string, args ...string) guac.Instruction { return guac.New(op, args...) }

// IF-7 section 3 step 2: the handshake size has three arguments within
// bounds.
func TestValidHandshakeSize_FR_ACC_03(t *testing.T) {
	ok := []guac.Instruction{ins("size", "1280", "720", "96"), ins("size", "64", "8192", "48")}
	bad := []guac.Instruction{
		ins("size", "1280", "720"), ins("size", "63", "720", "96"), ins("size", "1280", "9000", "96"),
		ins("size", "1280", "720", "500"), ins("size", "-1", "720", "96"), ins("key", "1", "1"),
		ins("size", "01280", "720", "96x"),
	}
	for _, in := range ok {
		if !ValidHandshakeSize(in) {
			t.Errorf("rejected %s", in)
		}
	}
	for _, in := range bad {
		if ValidHandshakeSize(in) {
			t.Errorf("accepted %s", in)
		}
	}
}

// With clipboard and file transfer disabled, a modified client that sends
// those instructions gets them dropped and refused with ack 771 (FR-ACC-05,
// IF-7 section 3.1).
func TestBrowserFilterDropsDisabledTransfers_FR_ACC_05(t *testing.T) {
	f := NewFilter(Flags{}, false)
	for _, in := range []guac.Instruction{
		ins("clipboard", "1", "text/plain"),
		ins("file", "2", "application/octet-stream", "secret.txt"),
		ins("put", "0", "3", "text/plain", "/x"),
	} {
		v := f.Browser(in)
		if v.Forward || !v.Dropped || len(v.Reply) != 1 || v.Reply[0].Opcode != "ack" || v.Reply[0].Arg(2) != statusForbidden {
			t.Errorf("%s: verdict %+v", in, v)
		}
	}
	// Data for the refused streams is dropped too.
	if v := f.Browser(ins("blob", "1", "c2VjcmV0")); v.Forward {
		t.Error("blob of a refused clipboard stream forwarded")
	}
	if v := f.Browser(ins("end", "1")); v.Forward {
		t.Error("end of a refused clipboard stream forwarded")
	}
	if v := f.Browser(ins("get", "0", "/")); v.Forward {
		t.Error("get forwarded without file transfer")
	}
}

func TestBrowserFilterAllowsEnabledTransfers_FR_ACC_05(t *testing.T) {
	f := NewFilter(Flags{Clipboard: true, FileTransfer: true}, false)
	if v := f.Browser(ins("clipboard", "1", "text/plain")); !v.Forward {
		t.Fatal("clipboard dropped although allowed")
	}
	if v := f.Browser(ins("blob", "1", "aGk=")); !v.Forward {
		t.Fatal("clipboard blob dropped")
	}
	if v := f.Browser(ins("end", "1")); !v.Forward {
		t.Fatal("clipboard end dropped")
	}
	if v := f.Browser(ins("blob", "1", "aGk=")); v.Forward {
		t.Fatal("blob after end forwarded")
	}
	// put and get need an object the server announced.
	if v := f.Browser(ins("get", "5", "/")); v.Forward {
		t.Fatal("get on an unannounced object forwarded")
	}
	if v := f.Server(ins("filesystem", "5", "Shared drive")); !v.Forward {
		t.Fatal("filesystem dropped although allowed")
	}
	if v := f.Browser(ins("get", "5", "/")); !v.Forward {
		t.Fatal("get on an announced object dropped")
	}
	if v := f.Browser(ins("put", "5", "7", "text/plain", "/a.txt")); !v.Forward {
		t.Fatal("put dropped")
	}
}

// A renewal with fewer flags restricts the running session (IF-7 section
// 3.2).
func TestFilterRenewalRestricts_FR_ACC_05(t *testing.T) {
	f := NewFilter(Flags{Clipboard: true}, false)
	if v := f.Browser(ins("clipboard", "1", "text/plain")); !v.Forward {
		t.Fatal("clipboard dropped")
	}
	f.SetFlags(Flags{})
	if v := f.Browser(ins("clipboard", "2", "text/plain")); v.Forward {
		t.Fatal("clipboard forwarded after the flag was removed")
	}
	if v := f.Server(ins("clipboard", "9", "text/plain")); v.Forward || len(v.Reply) != 1 {
		t.Fatalf("server clipboard after removal: %+v", v)
	}
}

// Server-side transfers are dropped and refused to the ray when the
// flags are off (IF-7 section 3.2, FR-ACC-05).
func TestServerFilterDropsDisabledTransfers_FR_ACC_05(t *testing.T) {
	f := NewFilter(Flags{}, false)
	for _, in := range []guac.Instruction{
		ins("clipboard", "4", "text/plain"),
		ins("file", "5", "application/pdf", "report.pdf"),
		ins("body", "1", "6", "text/plain", "/a"),
	} {
		v := f.Server(in)
		if v.Forward || len(v.Reply) != 1 || v.Reply[0].Arg(2) != statusForbidden {
			t.Errorf("%s: %+v", in, v)
		}
	}
	if v := f.Server(ins("blob", "4", "eA==")); v.Forward {
		t.Error("blob of refused server stream forwarded")
	}
	if v := f.Server(ins("end", "4")); v.Forward {
		t.Error("end of refused server stream forwarded")
	}
	if v := f.Server(ins("filesystem", "0", "drive")); v.Forward {
		t.Error("filesystem forwarded")
	}
	// The browser cannot use the object that was never announced.
	if v := f.Browser(ins("get", "0", "/")); v.Forward {
		t.Error("get forwarded")
	}
	// Drawing passes unchanged.
	if v := f.Server(ins("png", "14", "0", "0", "0", "iVBO")); !v.Forward {
		t.Error("drawing dropped")
	}
}

// The browser can only send instructions from the allow-list; handshake and
// connection instructions are never forwarded (IF-7 section 3.1, section 8.4).
func TestBrowserFilterRejectsHandshakeInstructions_FR_ACC_03(t *testing.T) {
	f := NewFilter(Flags{Clipboard: true, FileTransfer: true}, true)
	for _, in := range []guac.Instruction{
		ins("select", "rdp"), ins("connect", "VERSION_1_5_0", "evil.example", "3389"), ins("args", "hostname"),
		ins("name", "x"), ins("timezone", "UTC"), ins("audio"), ins("image", "image/png"), ins("pipe", "1", "text/plain", "x"),
		ins("argv", "1", "text/plain", "hostname"), ins("required", "password"), ins("error", "x", "512"),
		ins("png", "14", "0", "0", "0", "iVBO"), ins("size", "1", "1"), ins("key", "65", "2"), ins("mouse", "1", "1"),
	} {
		if v := f.Browser(in); v.Forward {
			t.Errorf("%s forwarded", in)
		}
	}
	for _, in := range []guac.Instruction{
		ins("size", "1024", "768"), ins("mouse", "10", "20", "1"), ins("key", "65", "1"), ins("sync", "123"),
		ins("nop"), ins("touch", "0", "1", "1", "5", "5", "0", "1"),
	} {
		if v := f.Browser(in); !v.Forward {
			t.Errorf("%s dropped", in)
		}
	}
	if v := f.Browser(ins("disconnect")); !v.Disconnect || v.Forward {
		t.Errorf("disconnect: %+v", v)
	}
}

// Prompted credentials: argv only after the server asked, only for user
// name, password and domain, and only in prompt mode (FR-ACC-06).
func TestArgvOnlyInPromptMode_FR_ACC_06(t *testing.T) {
	stored := NewFilter(Flags{}, false)
	if v := stored.Server(ins("required", "password")); v.Forward {
		t.Fatal("required forwarded for stored credentials")
	}
	if v := stored.Browser(ins("argv", "1", "text/plain", "password")); v.Forward {
		t.Fatal("argv forwarded for stored credentials")
	}

	prompt := NewFilter(Flags{}, true)
	if v := prompt.Browser(ins("argv", "1", "text/plain", "password")); v.Forward {
		t.Fatal("argv forwarded before required")
	}
	if v := prompt.Server(ins("required", "hostname")); v.Forward {
		t.Fatal("required for hostname forwarded")
	}
	if v := prompt.Server(ins("required", "username", "password")); !v.Forward {
		t.Fatal("required dropped")
	}
	if v := prompt.Browser(ins("argv", "1", "text/plain", "hostname")); v.Forward {
		t.Fatal("argv for hostname forwarded")
	}
	if v := prompt.Browser(ins("argv", "2", "text/plain", "password")); !v.Forward {
		t.Fatal("argv for password dropped")
	}
	if !prompt.SensitiveBrowserStream("2") {
		t.Fatal("argv stream not marked sensitive")
	}
	if v := prompt.Browser(ins("blob", "2", "c2VjcmV0")); !v.Forward || v.Record {
		t.Fatalf("argv blob: %+v", v)
	}
}

// Browser acks are forwarded only for streams the server opened.
func TestAckOnlyForServerStreams_FR_ACC_03(t *testing.T) {
	f := NewFilter(Flags{}, false)
	if v := f.Browser(ins("ack", "3", "OK", "0")); v.Forward {
		t.Fatal("ack for unknown stream forwarded")
	}
	f.Server(ins("img", "3", "14", "0", "image/png", "0", "0"))
	if v := f.Browser(ins("ack", "3", "OK", "0")); !v.Forward {
		t.Fatal("ack for img stream dropped")
	}
	f.Server(ins("end", "3"))
	if v := f.Browser(ins("ack", "3", "OK", "0")); v.Forward {
		t.Fatal("ack after end forwarded")
	}
}

// Removing a flag by renewal also cuts streams of that kind that are open
// (IF-7 section 3.2, FR-ACC-05).
func TestRenewalCutsOpenStreams_FR_ACC_05(t *testing.T) {
	f := NewFilter(Flags{Clipboard: true, FileTransfer: true}, false)
	f.Browser(ins("clipboard", "1", "text/plain"))
	f.Server(ins("file", "8", "text/plain", "a.txt"))
	f.Server(ins("filesystem", "2", "drive"))
	f.Server(ins("img", "9", "14", "0", "image/png", "0", "0"))
	f.SetFlags(Flags{})
	if v := f.Browser(ins("blob", "1", "eA==")); v.Forward {
		t.Fatal("blob on a cut clipboard stream forwarded")
	}
	if v := f.Server(ins("blob", "8", "eA==")); v.Forward {
		t.Fatal("blob on a cut file stream forwarded")
	}
	if v := f.Browser(ins("get", "2", "/")); v.Forward {
		t.Fatal("get on a forgotten object forwarded")
	}
	if v := f.Browser(ins("ack", "9", "OK", "0")); !v.Forward {
		t.Fatal("image stream ack dropped")
	}
	if v := f.Browser(ins("ack")); v.Forward {
		t.Fatal("ack without arguments forwarded")
	}
}
