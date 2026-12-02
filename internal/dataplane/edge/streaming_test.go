package edge_test

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sseBackend sends one event and holds the response open until release is
// closed, then sends a second one. There is no fallback timeout: a proxy
// that buffers the response delivers nothing until release, which the test
// closes only after it has read the first event.
func sseBackend(release <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = io.WriteString(w, "id: 1\ndata: first\n\n")
		_ = http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "id: 2\ndata: second\n\n")
	})
}

// TestServerSentEvents covers FR-ACC-02 (SSE): events reach the browser as
// the target flushes them, over HTTP/1.1 and HTTP/2 on the browser side.
// The 5-second deadline starts before the request, and the target only
// finishes after the first event has been read.
func TestServerSentEvents(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			h := newHarness(t)
			release := make(chan struct{})
			var once sync.Once
			releaseTarget := func() { once.Do(func() { close(release) }) }
			t.Cleanup(releaseTarget)
			h.tunnels.backends[crmID] = sseBackend(release)
			c := h.client(h2)
			login(c, aliceToken)

			type firstEvent struct {
				resp *http.Response
				br   *bufio.Reader
				ev   string
				err  error
			}
			got := make(chan firstEvent, 1)
			go func() {
				resp, err := c.Get("https://" + crmHost + "/events") //nolint:bodyclose // the test closes it after the first event
				if err != nil {
					got <- firstEvent{err: err}
					return
				}
				br := bufio.NewReader(resp.Body)
				var b strings.Builder
				for {
					line, err := br.ReadString('\n')
					b.WriteString(line)
					if err != nil || line == "\n" {
						got <- firstEvent{resp: resp, br: br, ev: b.String(), err: err}
						return
					}
				}
			}()
			var fe firstEvent
			select {
			case fe = <-got:
			case <-time.After(5 * time.Second):
				t.Fatal("first event not delivered while the target holds the response open: the proxy buffers SSE")
			}
			if fe.err != nil {
				t.Fatal(fe.err)
			}
			defer func() { _ = fe.resp.Body.Close() }()
			if h2 && fe.resp.ProtoMajor != 2 {
				t.Fatalf("protocol %s, want HTTP/2", fe.resp.Proto)
			}
			if ct := fe.resp.Header.Get("Content-Type"); ct != "text/event-stream" {
				t.Fatalf("content type %q", ct)
			}
			if !strings.Contains(fe.ev, "data: first") {
				t.Fatalf("first event %q", fe.ev)
			}
			releaseTarget()
			rest, _ := io.ReadAll(fe.br)
			if !strings.Contains(string(rest), "data: second") {
				t.Fatalf("second event missing: %q", rest)
			}
		})
	}
}

// uploadSize is the FR-ACC-02 upload size: 1 GiB, smaller under -short and
// in race detector builds (byte copying is about ten times slower there).
func uploadSize() int64 {
	switch {
	case testing.Short():
		return 16 << 20
	case raceEnabled:
		// 1 GiB takes about 40 s with the race detector; the full size
		// runs in builds without it.
		return 128 << 20
	default:
		return 1 << 30
	}
}

// patternReader yields n deterministic bytes. When done is set, it records
// when the client handed over the last byte.
type patternReader struct {
	n, off int64
	done   *atomic.Int64
}

func (p *patternReader) Read(b []byte) (int, error) {
	if p.off >= p.n {
		if p.done != nil {
			p.done.CompareAndSwap(0, time.Now().UnixNano())
		}
		return 0, io.EOF
	}
	if int64(len(b)) > p.n-p.off {
		b = b[:p.n-p.off]
	}
	for i := range b {
		b[i] = byte((p.off + int64(i)) * 7)
	}
	p.off += int64(len(b))
	return len(b), nil
}

// uploadBackend answers with the length and SHA-256 of the request body
// and records when its first byte arrived.
func uploadBackend(first *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hash := sha256.New()
		buf := make([]byte, 32<<10)
		k, err := io.ReadFull(r.Body, buf[:1])
		if k == 1 {
			first.CompareAndSwap(0, time.Now().UnixNano())
			hash.Write(buf[:1])
		}
		if errors.Is(err, io.EOF) { // empty body, for example the first GET
			_, _ = fmt.Fprintf(w, "0 %s", hex.EncodeToString(hash.Sum(nil)))
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m, err := io.CopyBuffer(hash, r.Body, buf)
		n := m + 1
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "%d %s", n, hex.EncodeToString(hash.Sum(nil)))
	})
}

// TestLargeChunkedUpload covers FR-ACC-02 and the WS4 criterion "chunked
// upload of 1 GB works through the proxy": a body of unknown length
// (chunked on HTTP/1.1, DATA frames on HTTP/2) arrives complete and
// unchanged at the target.
func TestLargeChunkedUpload(t *testing.T) {
	size := uploadSize()
	want := sha256.New()
	_, _ = io.Copy(want, &patternReader{n: size})
	wantBody := fmt.Sprintf("%d %s", size, hex.EncodeToString(want.Sum(nil)))
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			h := newHarness(t)
			var firstAtTarget, clientDone atomic.Int64
			h.tunnels.backends[crmID] = uploadBackend(&firstAtTarget)
			c := h.client(h2)
			c.Timeout = 10 * time.Minute
			login(c, aliceToken)
			// Obtain the application cookie first, so the upload is not
			// redirected through the portal.
			if resp, body := get(t, c, "https://"+crmHost+"/"); resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			// io.MultiReader hides the length, so the client streams it.
			req, err := http.NewRequest(http.MethodPost, "https://"+crmHost+"/upload", io.MultiReader(&patternReader{n: size, done: &clientDone}))
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || string(body) != wantBody {
				t.Fatalf("status %d, target saw %q, want %q", resp.StatusCode, body, wantBody)
			}
			if h2 && resp.ProtoMajor != 2 {
				t.Fatalf("protocol %s, want HTTP/2", resp.Proto)
			}
			// A proxy that buffers the body would hand the target its first
			// byte only after the client sent the last one.
			if f, d := firstAtTarget.Load(), clientDone.Load(); f == 0 || d == 0 || f >= d {
				t.Fatalf("target got its first byte at %d, client finished at %d: the proxy buffers the upload", f, d)
			}
			t.Logf("uploaded %d MiB in %s", size>>20, time.Since(start).Round(time.Millisecond))
		})
	}
}
