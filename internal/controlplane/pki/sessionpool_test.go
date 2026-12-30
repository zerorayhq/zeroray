package pki

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeSessions struct {
	mu      sync.Mutex
	next    int
	open    map[int]bool
	failErr error
}

func (f *fakeSessions) openFn() (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failErr != nil {
		return 0, f.failErr
	}
	f.next++
	if f.open == nil {
		f.open = map[int]bool{}
	}
	f.open[f.next] = true
	return f.next, nil
}

func (f *fakeSessions) closeFn(h int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.open, h)
}

func (f *fakeSessions) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.open)
}

// TestSessionPoolBoundsAndReuse_NFR_PERF_03: the pool lends up to size
// sessions at once, opens them on demand, reuses returned ones and closes
// them all on close.
func TestSessionPoolBoundsAndReuse_NFR_PERF_03(t *testing.T) {
	f := &fakeSessions{}
	p := newSessionPool(3, f.openFn, f.closeFn)
	var inFlight, peak atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := p.get()
			if err != nil {
				t.Error(err)
				return
			}
			n := inFlight.Add(1)
			for {
				old := peak.Load()
				if n <= old || peak.CompareAndSwap(old, n) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			inFlight.Add(-1)
			p.put(h)
		}()
	}
	wg.Wait()
	if got := peak.Load(); got != 3 {
		t.Fatalf("peak lent sessions %d, want 3", got)
	}
	if f.next != 3 {
		t.Fatalf("opened %d sessions, want 3", f.next)
	}
	p.close()
	if f.count() != 0 {
		t.Fatalf("%d sessions left open after close", f.count())
	}
	if _, err := p.get(); !errors.Is(err, errPoolClosed) {
		t.Fatalf("get after close: %v", err)
	}
}

// TestSessionPoolDiscard_FR_CRT_04: a failed session is closed together
// with the idle ones, and the next loan opens a fresh session.
func TestSessionPoolDiscard_FR_CRT_04(t *testing.T) {
	f := &fakeSessions{}
	p := newSessionPool(4, f.openFn, f.closeFn)
	a, _ := p.get()
	b, _ := p.get()
	p.put(b)
	p.discard(a)
	if f.count() != 0 {
		t.Fatalf("%d sessions open after discard, want 0", f.count())
	}
	c, err := p.get()
	if err != nil || c == a || c == b {
		t.Fatalf("got session %d (%v), want a new one", c, err)
	}
	p.put(c)
	p.close()
}

// TestSessionPoolOpenFailure_FR_CRT_04: an open failure is returned when no
// session is open; with a session lent, the caller waits for it instead
// (for example when the token's session limit is reached).
func TestSessionPoolOpenFailure_FR_CRT_04(t *testing.T) {
	f := &fakeSessions{failErr: errors.New("no session")}
	p := newSessionPool(2, f.openFn, f.closeFn)
	if _, err := p.get(); err == nil {
		t.Fatal("open failure not returned")
	}
	f.mu.Lock()
	f.failErr = nil
	f.mu.Unlock()
	a, err := p.get()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failErr = errors.New("session limit")
	f.mu.Unlock()
	got := make(chan int)
	go func() {
		h, err := p.get()
		if err != nil {
			t.Error(err)
		}
		got <- h
	}()
	time.Sleep(20 * time.Millisecond)
	p.put(a)
	if h := <-got; h != a {
		t.Fatalf("waiter got %d, want the returned session %d", h, a)
	}
	p.put(a)
	p.close()
}

// TestSessionPoolCloseWaits_FR_CRT_04: close waits for lent sessions, so the
// module is never finalized under a running C_Sign.
func TestSessionPoolCloseWaits_FR_CRT_04(t *testing.T) {
	f := &fakeSessions{}
	p := newSessionPool(2, f.openFn, f.closeFn)
	h, _ := p.get()
	done := make(chan struct{})
	go func() { p.close(); close(done) }()
	select {
	case <-done:
		t.Fatal("close returned while a session was lent")
	case <-time.After(20 * time.Millisecond):
	}
	p.put(h)
	<-done
	if f.count() != 0 {
		t.Fatalf("%d sessions open after close", f.count())
	}
}

func TestDefaultPKCS11Sessions_NFR_PERF_03(t *testing.T) {
	for in, want := range map[int]int{1: 2, 2: 2, 4: 4, 8: 8, 64: 8} {
		if got := clampSessions(in); got != want {
			t.Errorf("clampSessions(%d) = %d, want %d", in, got, want)
		}
	}
	if n := DefaultPKCS11Sessions(); n < minPKCS11Sessions || n > maxPKCS11Sessions {
		t.Fatalf("DefaultPKCS11Sessions() = %d", n)
	}
}
