package remote

import (
	"sync"

	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// Flags are the grant flags the filter enforces (FR-ACC-05, IF-5 `flags`).
type Flags struct {
	Clipboard    bool
	FileTransfer bool
}

// Size bounds of IF-7 section 3 step 2.
const (
	minSize = guac.MinSize
	maxSize = guac.MaxSize
)

// statusForbidden is Guacamole status 0x0303 (CLIENT_FORBIDDEN), sent in the
// `ack` that refuses a dropped stream (IF-7 section 3.1).
const statusForbidden = "771"

// promptable are the only parameters a browser may answer with `argv`
// (FR-ACC-06, IF-7 section 3.1).
var promptable = map[string]bool{"username": true, "password": true, "domain": true}

type streamKind int

const (
	kindClipboard streamKind = iota + 1
	kindFile
	kindArgv
)

// Filter is the IF-7 instruction filter of one channel (section 3.1 and
// 3.2). It is safe for concurrent use by the two relay directions.
type Filter struct {
	mu     sync.Mutex
	flags  Flags
	prompt bool // credential mode prompt (FR-ACC-06)

	browserOpen   map[string]streamKind // browser streams forwarded to the ray
	browserDenied map[string]bool       // browser streams refused with ack 771
	serverOpen    map[string]streamKind // server streams forwarded to the browser (0 for non-transfer streams)
	serverDenied  map[string]bool       // server streams refused with ack 771
	objects       map[string]bool       // filesystem objects announced to the browser
	required      map[string]bool       // parameters the server asked for
}

// NewFilter returns a filter for the given grant flags and credential mode.
func NewFilter(flags Flags, prompt bool) *Filter {
	return &Filter{
		flags:         flags,
		prompt:        prompt,
		browserOpen:   map[string]streamKind{},
		browserDenied: map[string]bool{},
		serverOpen:    map[string]streamKind{},
		serverDenied:  map[string]bool{},
		objects:       map[string]bool{},
		required:      map[string]bool{},
	}
}

// SetFlags applies the flags of a renewed grant; fewer flags restrict the
// running session (IF-7 section 3.2, last paragraph). Clipboard or file
// streams that are open when their flag is removed are cut: their further
// `blob` and `end` instructions are dropped in both directions, and announced
// filesystem objects are forgotten.
func (f *Filter) SetFlags(fl Flags) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flags = fl
	cut := func(k streamKind) bool {
		return k == kindClipboard && !fl.Clipboard || k == kindFile && !fl.FileTransfer
	}
	for s, k := range f.browserOpen {
		if cut(k) {
			delete(f.browserOpen, s)
			f.browserDenied[s] = true
		}
	}
	for s, k := range f.serverOpen {
		if cut(k) {
			delete(f.serverOpen, s)
			f.serverDenied[s] = true
		}
	}
	if !fl.FileTransfer {
		clear(f.objects)
	}
}

// BrowserVerdict is the decision for one browser instruction.
type BrowserVerdict struct {
	// Forward the instruction to the ray.
	Forward bool
	// Record it (IF-10 section 2.2: `key` and three-argument `mouse`).
	Record bool
	// UserInput counts as activity for the idle timers (IF-7 section 5).
	UserInput bool
	// Disconnect: the user ended the session (close 1000).
	Disconnect bool
	// Dropped: counted in the dropped-instructions metric.
	Dropped bool
	// Reply is sent back to the browser (refusal of a stream opener).
	Reply []guac.Instruction
}

// ServerVerdict is the decision for one server instruction.
type ServerVerdict struct {
	// Forward the instruction to the browser (and the recording).
	Forward bool
	// Reply is sent back to the ray (refusal of a server stream).
	Reply []guac.Instruction
}

func isIndex(s string) bool {
	if s == "" || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func inRange(s string, lo, hi int) bool { return guac.InRange(s, lo, hi) }

func isInt(s string) bool {
	if s != "" && s[0] == '-' {
		s = s[1:]
	}
	return isIndex(s)
}

func deny(stream string) guac.Instruction {
	return guac.New("ack", stream, "Forbidden", statusForbidden)
}

// ValidHandshakeSize checks the first browser instruction: `size` with
// width, height and DPI in bounds (IF-7 section 3 step 2).
func ValidHandshakeSize(in guac.Instruction) bool { return guac.ValidHandshakeSize(in) }

// Browser decides on one browser instruction after the initial size (IF-7
// section 3.1). Everything not in the table is dropped.
func (f *Filter) Browser(in guac.Instruction) BrowserVerdict {
	f.mu.Lock()
	defer f.mu.Unlock()
	drop := BrowserVerdict{Dropped: true}
	a := in.Args
	switch in.Opcode {
	case "size":
		if len(a) == 2 && inRange(a[0], minSize, maxSize) && inRange(a[1], minSize, maxSize) {
			return BrowserVerdict{Forward: true, UserInput: true}
		}
	case "mouse":
		if len(a) == 3 && isInt(a[0]) && isInt(a[1]) && isIndex(a[2]) {
			return BrowserVerdict{Forward: true, Record: true, UserInput: true}
		}
	case "touch":
		if len(a) == 7 && isIndex(a[0]) {
			return BrowserVerdict{Forward: true, UserInput: true}
		}
	case "key":
		if len(a) == 2 && isIndex(a[0]) && (a[1] == "0" || a[1] == "1") {
			return BrowserVerdict{Forward: true, Record: true, UserInput: true}
		}
	case "sync":
		if len(a) == 1 && isIndex(a[0]) {
			return BrowserVerdict{Forward: true}
		}
	case "nop":
		if len(a) == 0 {
			return BrowserVerdict{Forward: true}
		}
	case "disconnect":
		return BrowserVerdict{Disconnect: true}
	case "clipboard":
		if len(a) != 2 || !isIndex(a[0]) {
			return drop
		}
		return f.openBrowserStream(a[0], kindClipboard, f.flags.Clipboard)
	case "file":
		if len(a) != 3 || !isIndex(a[0]) {
			return drop
		}
		return f.openBrowserStream(a[0], kindFile, f.flags.FileTransfer)
	case "put":
		if len(a) != 4 || !isIndex(a[1]) {
			return drop
		}
		return f.openBrowserStream(a[1], kindFile, f.flags.FileTransfer && f.objects[a[0]])
	case "get":
		if len(a) == 2 && f.flags.FileTransfer && f.objects[a[0]] {
			return BrowserVerdict{Forward: true, UserInput: true}
		}
	case "argv":
		if len(a) != 3 || !isIndex(a[0]) {
			return drop
		}
		return f.openBrowserStream(a[0], kindArgv, f.prompt && promptable[a[2]] && f.required[a[2]])
	case "blob", "end":
		if len(a) < 1 {
			return drop
		}
		s := a[0]
		if in.Opcode == "blob" && len(a) != 2 || in.Opcode == "end" && len(a) != 1 {
			return drop
		}
		if _, ok := f.browserOpen[s]; ok {
			if in.Opcode == "end" {
				delete(f.browserOpen, s)
			}
			return BrowserVerdict{Forward: true, UserInput: true}
		}
		if in.Opcode == "end" {
			delete(f.browserDenied, s)
		}
	case "ack":
		if len(a) == 3 {
			if _, ok := f.serverOpen[a[0]]; ok {
				return BrowserVerdict{Forward: true}
			}
		}
	}
	return drop
}

func (f *Filter) openBrowserStream(stream string, k streamKind, allowed bool) BrowserVerdict {
	if _, busy := f.browserOpen[stream]; busy || !allowed {
		f.browserDenied[stream] = true
		return BrowserVerdict{Dropped: true, Reply: []guac.Instruction{deny(stream)}}
	}
	delete(f.browserDenied, stream)
	f.browserOpen[stream] = k
	return BrowserVerdict{Forward: true, UserInput: true}
}

// serverStreamOpeners maps opcodes that open a server stream to the index of
// the stream argument.
var serverStreamOpeners = map[string]int{
	"img": 0, "audio": 0, "video": 0, "pipe": 0, "argv": 0,
	"clipboard": 0, "file": 0, "body": 1,
}

// Server decides on one server instruction (IF-7 section 3.2). Drawing and
// all other instructions are forwarded unchanged.
func (f *Filter) Server(in guac.Instruction) ServerVerdict {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := in.Args
	switch in.Opcode {
	case "clipboard":
		return f.serverStream(in, f.flags.Clipboard)
	case "file", "body":
		return f.serverStream(in, f.flags.FileTransfer)
	case "filesystem":
		if len(a) >= 1 && f.flags.FileTransfer {
			f.objects[a[0]] = true
			return ServerVerdict{Forward: true}
		}
		return ServerVerdict{}
	case "undefine":
		if len(a) >= 1 {
			delete(f.objects, a[0])
		}
		return ServerVerdict{Forward: true}
	case "required":
		if !f.prompt || len(a) == 0 {
			return ServerVerdict{}
		}
		for _, p := range a {
			if !promptable[p] {
				return ServerVerdict{}
			}
		}
		for _, p := range a {
			f.required[p] = true
		}
		return ServerVerdict{Forward: true}
	case "blob", "end":
		if len(a) >= 1 && f.serverDenied[a[0]] {
			if in.Opcode == "end" {
				delete(f.serverDenied, a[0])
			}
			return ServerVerdict{}
		}
		if in.Opcode == "end" && len(a) >= 1 {
			delete(f.serverOpen, a[0])
		}
		return ServerVerdict{Forward: true}
	case "ack":
		// An error status closes the browser stream it acknowledges.
		if len(a) == 3 && a[2] != "0" {
			delete(f.browserOpen, a[0])
		}
		return ServerVerdict{Forward: true}
	}
	if idx, ok := serverStreamOpeners[in.Opcode]; ok && idx < len(a) {
		f.serverOpen[a[idx]] = 0
	}
	return ServerVerdict{Forward: true}
}

func (f *Filter) serverStream(in guac.Instruction, allowed bool) ServerVerdict {
	idx := serverStreamOpeners[in.Opcode]
	if idx >= len(in.Args) {
		return ServerVerdict{}
	}
	s := in.Args[idx]
	if !allowed {
		f.serverDenied[s] = true
		return ServerVerdict{Reply: []guac.Instruction{deny(s)}}
	}
	delete(f.serverDenied, s)
	k := kindFile
	if in.Opcode == "clipboard" {
		k = kindClipboard
	}
	f.serverOpen[s] = k
	return ServerVerdict{Forward: true}
}

// SensitiveBrowserStream reports whether a browser `blob` or `end` belongs to
// an `argv` stream, whose content is never logged or recorded (IF-7 section
// 6).
func (f *Filter) SensitiveBrowserStream(stream string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.browserOpen[stream] == kindArgv
}
