package remote

import (
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// firstFrameProbeInterval is how often the ray sends guacd a `nop` until
// the first frame (ADR-0074 decision 2). A variable so that tests can
// shorten it.
var firstFrameProbeInterval = time.Second

// inputGate serializes everything the ray writes to guacd after `ready`
// and holds back the browser input that guacd 1.6 cannot take before its
// connection to the target is up (ADR-0074, issue #154).
//
// guacd installs its `size` and `mouse` handlers when the user joins, but
// its VNC plugin creates the libvncclient client and the display render
// thread only once the RFB handshake with the target has finished. A `size`
// before then dereferences a NULL rfbClient in libvncclient and a `mouse`
// a NULL render thread: the connection process dies with SIGSEGV, logs
// nothing, and guacd's parent keeps the ray's socket open until the ray
// writes again. The browser sends `size` 250 ms after it opens the channel
// (the first ResizeObserver callback of @zeroray/remote-client), so a target
// that takes longer than that to finish the RFB handshake lost the session.
//
// Until guacd's first `sync` (its first frame, sent after the plugin has
// set up the target connection and the display) the gate therefore keeps
// the latest browser `size` and sends it right after that `sync`, and drops
// `mouse` and `touch`: there is nothing on screen to point at yet. All other
// instructions pass at once, so a credential prompt (`required`, answered
// with `argv` streams) still works before the first frame.
type inputGate struct {
	mu   sync.Mutex
	w    *guac.Writer
	open bool
	size *guac.Instruction
}

// fromBrowser forwards one browser instruction to guacd or holds it back.
func (g *inputGate) fromBrowser(in guac.Instruction) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open {
		switch in.Opcode {
		case "size":
			g.size = &in
			return nil
		case "mouse", "touch":
			return nil
		}
	}
	return g.w.Write(in)
}

// firstFrame opens the gate and sends the held-back size; it reports
// whether this call opened it.
func (g *inputGate) firstFrame() (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open {
		return false, nil
	}
	g.open = true
	if g.size == nil {
		return true, nil
	}
	in := *g.size
	g.size = nil
	return true, g.w.Write(in)
}

func (g *inputGate) isOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open
}

// probe sends `nop` to guacd every interval until the first frame or until
// stop is closed. guacd's parent process notices that a connection process
// has died only when it fails to pass on data from the ray; without the
// probe a session whose connection process died before drawing would wait
// for browser input that never comes (ADR-0074 decision 2).
func (g *inputGate) probe(interval time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		g.mu.Lock()
		var err error
		open := g.open
		if !open {
			err = g.w.Write(guac.New("nop"))
		}
		g.mu.Unlock()
		if open || err != nil {
			return
		}
	}
}

// relay copies browser instructions (already filtered by the data plane)
// to guacd through the input gate and guacd instructions to the stream,
// rewriting the text of `error` instructions. When guacd ends the session
// before its first frame without an `error` or a `disconnect` from either
// side, the ray reports a server error
// to the browser, so the client shows a reason instead of waiting.
func relay(stream net.Conn, sr *guac.Reader, gd net.Conn, gr *guac.Reader, log *slog.Logger, now func() time.Time) {
	start := now()
	gate := &inputGate{w: guac.NewWriter(gd)}
	stopProbe := make(chan struct{})
	defer close(stopProbe)
	go gate.probe(firstFrameProbeInterval, stopProbe)
	// closing is set before the relay closes guacd's connection itself, so
	// the guacd direction can tell its own end from guacd's.
	var closing atomic.Bool
	// disconnected is set when either side sent `disconnect`: guacd closing
	// the connection after that is a clean end, even before the first frame.
	var disconnected atomic.Bool
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		// The size reader may hold buffered bytes, so it keeps reading, now
		// with the IF-7 browser instruction limit.
		sr.SetLimit(8192)
		for {
			in, err := sr.Read()
			if err != nil {
				return
			}
			if in.Opcode == "disconnect" {
				disconnected.Store(true)
			}
			if err := gate.fromBrowser(in); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		w := guac.NewWriter(stream)
		var batch []guac.Instruction
		sawError := false
		for {
			in, err := gr.Read()
			if err != nil {
				// net.ErrClosed: the ray closed the connection itself (the
				// browser side ended, or a revocation).
				if !closing.Load() && !errors.Is(err, net.ErrClosed) && !sawError && !disconnected.Load() && !gate.isOpen() {
					log.Warn("remote: guacd ended the session before the first frame without an error; its connection process may have crashed (see guacd's log)",
						"after_ms", now().Sub(start).Milliseconds())
					batch = append(batch, guac.New("error", statusNames[statusServerError], statusServerError))
				}
				_ = w.Write(batch...)
				return
			}
			switch in.Opcode {
			case "disconnect":
				disconnected.Store(true)
			case "error":
				sawError = true
				code := in.Arg(1)
				name := statusNames[code]
				if name == "" {
					name = "Error"
				}
				in = guac.New("error", name, code)
			case "sync":
				opened, err := gate.firstFrame()
				if opened {
					log.Info("remote: first frame from guacd", "after_ms", now().Sub(start).Milliseconds())
				}
				if err != nil {
					_ = w.Write(append(batch, in)...)
					return
				}
			}
			batch = append(batch, in)
			if gr.Buffered() == 0 || len(batch) >= 256 {
				if err := w.Write(batch...); err != nil {
					return
				}
				batch = batch[:0]
			}
		}
	}()
	<-done
	closing.Store(true)
	_ = stream.Close()
	_ = gd.Close()
	<-done
}
