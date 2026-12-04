package remote

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// startSession prepares an SSH session against the fake guacd, runs it on
// a pipe and writes the initial size followed by early. It returns the data
// plane end of the stream and a channel closed when Run returns.
func startSession(t *testing.T, f *fixture, early ...guac.Instruction) (net.Conn, <-chan struct{}) {
	t.Helper()
	s, code, msg := f.gw.Prepare(f.params(nil), f.binding(), sshTarget)
	if s == nil {
		t.Fatalf("prepare: %v %s", code, msg)
	}
	dp, conn := net.Pipe()
	done := make(chan struct{})
	go func() { s.Run(context.Background(), conn); close(done) }()
	go func() {
		_ = guac.NewWriter(dp).Write(append([]guac.Instruction{guac.New("size", "1280", "720", "96")}, early...)...)
	}()
	t.Cleanup(func() {
		_ = dp.Close()
		<-done
	})
	return dp, done
}

// received returns the opcodes guacd received after `ready`, without the
// ray's `nop` probes.
func (g *fakeGuacd) received() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var ops []string
	for _, in := range g.post {
		if in.Opcode != "nop" {
			ops = append(ops, in.String())
		}
	}
	return ops
}

// closeAfterReady closes guacd's side of the session once it is ready, as
// guacd's parent does after the connection process died.
func (g *fakeGuacd) closeAfterReady() {
	go func() {
		<-g.rdy
		g.mu.Lock()
		c := g.conn
		g.mu.Unlock()
		_ = c.Close()
	}()
}

// guacd 1.6 dies when its VNC plugin gets `size` or `mouse` before it has
// connected to the target (issue #154). The ray holds back the browser's
// resize until guacd's first frame and then sends the latest one, drops
// pointer input until then, and passes everything else at once
// (FR-ACC-03, ADR-0074).
func TestRelayHoldsResizeAndPointerUntilFirstFrame_FR_ACC_03(t *testing.T) {
	f := newFixture(t)
	dp, _ := startSession(t, f,
		guac.New("size", "1024", "700"),
		guac.New("mouse", "10", "10", "1"),
		guac.New("touch", "0", "10", "10", "1", "1", "0", "1"),
		guac.New("size", "1100", "720"),
		guac.New("key", "65", "1"),
	)
	go func() { _, _ = guac.NewReader(dp, 0).Read() }()
	f.guacd.waitAfterReady(t, "key")
	time.Sleep(100 * time.Millisecond)
	if got := f.guacd.received(); len(got) != 1 || got[0] != guac.New("key", "65", "1").String() {
		t.Fatalf("guacd received %v before its first frame, want only the key", got)
	}
	f.guacd.send(guac.New("sync", "1"))
	f.guacd.waitAfterReady(t, "size")
	_ = guac.NewWriter(dp).Write(guac.New("mouse", "20", "20", "0"))
	f.guacd.waitAfterReady(t, "mouse")
	want := []string{
		guac.New("key", "65", "1").String(),
		guac.New("size", "1100", "720").String(),
		guac.New("mouse", "20", "20", "0").String(),
	}
	if got := f.guacd.received(); strings.Join(got, "") != strings.Join(want, "") {
		t.Fatalf("guacd received %v, want %v", got, want)
	}
}

// Until the first frame the ray sends guacd a `nop` every interval, so
// guacd's parent notices a connection process that died (issue #154,
// ADR-0074). After the first frame it stops.
func TestRelayProbesGuacdUntilFirstFrame_FR_ACC_03(t *testing.T) {
	saved := firstFrameProbeInterval
	firstFrameProbeInterval = 50 * time.Millisecond
	t.Cleanup(func() { firstFrameProbeInterval = saved })
	f := newFixture(t)
	dp, _ := startSession(t, f)
	go func() {
		r := guac.NewReader(dp, 0)
		for {
			if _, err := r.Read(); err != nil {
				return
			}
		}
	}()
	f.guacd.waitAfterReady(t, "nop")
	f.guacd.send(guac.New("sync", "1"))
	time.Sleep(200 * time.Millisecond) // the sync reaches the ray
	count := func() int {
		f.guacd.mu.Lock()
		defer f.guacd.mu.Unlock()
		n := 0
		for _, in := range f.guacd.post {
			if in.Opcode == "nop" {
				n++
			}
		}
		return n
	}
	before := count()
	time.Sleep(500 * time.Millisecond)
	if after := count(); after != before {
		t.Fatalf("%d nop probes after the first frame", after-before)
	}
}

// When guacd closes the session before its first frame without an
// `error`, the browser gets a server error instead of an open channel that
// never draws, and the ray logs why (issue #154, ADR-0074).
func TestRelayReportsGuacdEndBeforeFirstFrame_FR_ACC_03(t *testing.T) {
	f := newFixture(t)
	f.guacd.closeAfterReady()
	dp, done := startSession(t, f)
	in, err := guac.NewReader(dp, 0).Read()
	if err != nil || in.Opcode != "error" || in.Arg(0) != "Server error" || in.Arg(1) != statusServerError {
		t.Fatalf("got %v %v, want error Server error 512", in, err)
	}
	<-done
	if !strings.Contains(f.logs.String(), "before the first frame") {
		t.Fatalf("no log line for the early end:\n%s", f.logs.String())
	}
}

// A session that ends after the first frame, that guacd ends with its own
// `error`, or that either side ended with `disconnect` gets no extra error
// from the ray and no crash warning in its log (ADR-0074).
func TestRelayNoExtraErrorAfterFrameOrGuacdError_FR_ACC_03(t *testing.T) {
	for name, tc := range map[string]struct {
		server  *guac.Instruction // guacd sends this, the stream receives it
		browser *guac.Instruction // the browser sends this, guacd receives it
	}{
		"after first frame":  {server: ptr(guac.New("sync", "1"))},
		"guacd error":        {server: ptr(guac.New("error", "Unable to connect", "519"))},
		"guacd disconnect":   {server: ptr(guac.New("disconnect"))},
		"browser disconnect": {browser: ptr(guac.New("disconnect"))},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			var early []guac.Instruction
			if tc.server != nil {
				f.guacd.send(*tc.server)
			}
			if tc.browser != nil {
				early = append(early, *tc.browser)
			}
			dp, done := startSession(t, f, early...)
			r := guac.NewReader(dp, 0)
			if tc.server != nil {
				if in, err := r.Read(); err != nil || in.Opcode != tc.server.Opcode {
					t.Fatalf("got %v %v, want %s", in, err, tc.server.Opcode)
				}
			}
			if tc.browser != nil {
				f.guacd.waitAfterReady(t, tc.browser.Opcode)
			}
			f.guacd.mu.Lock()
			c := f.guacd.conn
			f.guacd.mu.Unlock()
			_ = c.Close()
			if in, err := r.Read(); err == nil {
				t.Fatalf("got %v after guacd closed, want the end of the stream", in)
			}
			<-done
			if strings.Contains(f.logs.String(), "before the first frame") {
				t.Fatalf("early end logged:\n%s", f.logs.String())
			}
		})
	}
}

func ptr(in guac.Instruction) *guac.Instruction { return &in }

// A credential prompt runs before the first frame: the `argv`, `blob` and
// `end` that answer guacd's `required` reach guacd at once, while of
// several resizes only the latest is held for the first frame (FR-ACC-06,
// FR-ACC-03, ADR-0074).
func TestRelayPassesPromptAnswerBeforeFirstFrame_FR_ACC_06_FR_ACC_03(t *testing.T) {
	f := newFixture(t)
	answer := []guac.Instruction{
		guac.New("argv", "1", "text/plain", "password"),
		guac.New("blob", "1", "VEVTVC1PTkxZ"), // base64 of "TEST-ONLY"
		guac.New("end", "1"),
	}
	dp, _ := startSession(t, f,
		guac.New("size", "800", "600"),
		answer[0],
		guac.New("size", "900", "650"),
		answer[1],
		answer[2],
		guac.New("size", "1000", "700"),
	)
	go func() { _, _ = guac.NewReader(dp, 0).Read() }()
	f.guacd.waitAfterReady(t, "end")
	time.Sleep(100 * time.Millisecond)
	var want []string
	for _, in := range answer {
		want = append(want, in.String())
	}
	if got := f.guacd.received(); strings.Join(got, "") != strings.Join(want, "") {
		t.Fatalf("guacd received %v before its first frame, want only the prompt answer %v", got, want)
	}
	f.guacd.send(guac.New("sync", "1"))
	f.guacd.waitAfterReady(t, "size")
	time.Sleep(100 * time.Millisecond)
	want = append(want, guac.New("size", "1000", "700").String())
	if got := f.guacd.received(); strings.Join(got, "") != strings.Join(want, "") {
		t.Fatalf("guacd received %v, want %v", got, want)
	}
}
