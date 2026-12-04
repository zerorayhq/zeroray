package pki

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// keyScanner looks for the private key of any of a set of public keys in
// bytes (FR-CRT-04 acceptance test: "no CA, master or grant private key
// exists outside the PKCS#11 token"). It finds:
//   - structured encodings: PEM blocks, PKCS#8 and SEC 1 DER;
//   - those encodings and raw keys inside base64, base64url and hex runs;
//   - raw keys as live objects hold them: a 32-byte P-256 scalar big-endian
//     (Go's internal form) or byte-reversed (big.Int limbs, OpenSSL BIGNUM),
//     and a 32-byte Ed25519 seed, including the seed||public layout of
//     ed25519.PrivateKey.
//
// Raw windows are tested at every offset of small inputs and at 8-byte
// alignment in process memory, after a cheap filter that drops windows with
// several zero bytes or no high bit (pointers, integers, text). In process
// memory, raw keys in the register slots of a signal frame are reported
// apart (signalFrames, ADR-0071).
type keyScanner struct {
	ec    []*ecdsa.PublicKey
	ed    []ed25519.PublicKey
	edRaw [][]byte
}

func newKeyScanner(pubs ...crypto.PublicKey) *keyScanner {
	k := &keyScanner{}
	for _, p := range pubs {
		switch p := p.(type) {
		case *ecdsa.PublicKey:
			k.ec = append(k.ec, p)
		case ed25519.PublicKey:
			k.ed = append(k.ed, p)
			k.edRaw = append(k.edRaw, []byte(p))
		}
	}
	return k
}

func (k *keyScanner) matchesPublic(pub crypto.PublicKey) bool {
	for _, p := range k.ec {
		if p.Equal(pub) {
			return true
		}
	}
	for _, p := range k.ed {
		if p.Equal(pub) {
			return true
		}
	}
	return false
}

// matchesScalar reports which key b (32 bytes, big-endian) belongs to as a
// P-256 private scalar or an Ed25519 seed, or "" for none.
func (k *keyScanner) matchesScalar(b []byte) string {
	if len(b) != 32 {
		return ""
	}
	if len(k.ec) > 0 {
		if priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), b); err == nil {
			for i, p := range k.ec {
				if p.Equal(&priv.PublicKey) {
					return "P-256 key " + strconv.Itoa(i)
				}
			}
		}
	}
	if len(k.ed) > 0 {
		pub := ed25519.NewKeyFromSeed(b).Public().(ed25519.PublicKey)
		for i, p := range k.ed {
			if p.Equal(pub) {
				return "Ed25519 key " + strconv.Itoa(i)
			}
		}
	}
	return ""
}

// plausible drops windows that cannot be uniformly random key bytes.
func plausible(w []byte) bool {
	zeros, high := 0, false
	for _, c := range w {
		if c == 0 {
			zeros++
		}
		if c >= 0x80 {
			high = true
		}
	}
	return zeros <= 3 && high
}

// scanRaw tests 32-byte windows at offsets 0, step, 2*step, ... as raw keys
// in both byte orders, and the 32 bytes before each known Ed25519 public
// key as its seed. A matching window at offset i is not reported when
// ignore(i, finding) is true (nil reports every match); ignore is called
// only for matches.
func (k *keyScanner) scanRaw(b []byte, step int, ignore func(i int, finding string) bool) []string {
	var found []string
	report := func(i int, f string) {
		if ignore == nil || !ignore(i, f) {
			found = append(found, f)
		}
	}
	var rev [32]byte
	for i := 0; i+32 <= len(b); i += step {
		w := b[i : i+32]
		if !plausible(w) {
			continue
		}
		if m := k.matchesScalar(w); m != "" {
			report(i, m+": raw at "+strconv.Itoa(i))
			continue
		}
		for j := range 32 {
			rev[j] = w[31-j]
		}
		if m := k.matchesScalar(rev[:]); m != "" {
			report(i, m+": byte-reversed raw at "+strconv.Itoa(i))
		}
	}
	for _, pub := range k.edRaw {
		for i := 0; ; {
			j := bytes.Index(b[i:], pub)
			if j < 0 {
				break
			}
			at := i + j
			if m := ""; at >= 32 {
				if m = k.matchesScalar(b[at-32 : at]); m != "" {
					report(at-32, m+": seed||public at "+strconv.Itoa(at-32))
				}
			}
			i = at + 1
		}
	}
	return found
}

// Layout of a Linux x86-64 signal frame (arch/x86/include/uapi/asm/
// sigcontext.h and the Intel SDM, XSAVE standard format). When a signal is
// delivered, the kernel saves the interrupted thread's registers on the signal
// stack: the general purpose registers in struct sigcontext, and the x87,
// SSE, AVX and AVX-512 state in an XSAVE area ("fpstate", 64-byte aligned)
// followed by a magic word.
const (
	fpXStateMagic1 = 0x46505853 // _fpx_sw_bytes.magic1, at fpstate+464
	fpXStateMagic2 = 0x46505845 // after the XSAVE area, at fpstate+xstate_size
	fpSWBytes      = 464        // struct _fpx_sw_bytes: magic1, extended_size, xfeatures, xstate_size
	xsaveHeader    = 512        // XSAVE header: xstate_bv, xcomp_bv, 48 reserved bytes
	// Smallest XSAVE area: 512-byte legacy region and 64-byte header.
	minXStateSize = 512 + 64
	// Largest XSAVE area accepted (AVX-512 is about 2.8 KiB, AMX about 11 KiB).
	maxXStateSize = 16 << 10
	// struct sigcontext: the general purpose registers r8 to r15, rdi, rsi,
	// rbp, rbx, rdx, rax, rcx and rsp are its first 128 bytes, and the
	// pointer to the XSAVE area is at offset 184.
	sigcontextGPRs    = 128
	sigcontextFPState = 184
)

// xsaveSlots are the parts of a standard-format XSAVE area that hold vector
// register contents, with the state component (bit of xfeatures) each
// belongs to: XMM0-15 in the legacy region, the upper halves of YMM0-15, the
// upper halves of ZMM0-15 and ZMM16-31. Everything else (x87 registers,
// control words, padding, software bytes, header, MPX, opmask, PKRU) is not
// where a register value of the token sits and is not exempt.
var xsaveSlots = []struct{ feature, off, size int }{
	{1, 160, 256},   // SSE: XMM0-15
	{2, 576, 256},   // AVX: YMM_Hi128
	{6, 1152, 512},  // AVX-512: ZMM_Hi256
	{7, 1664, 1024}, // AVX-512: Hi16_ZMM (ZMM16-31, used by glibc's EVEX string functions)
}

// signalFrame is a signal frame recognized in a view of memory; offsets are
// relative to that view.
type signalFrame struct {
	fp        int    // XSAVE area
	size      int    // xstate_size
	xfeatures uint64 // state components the area holds
	gprs      int    // struct sigcontext, or -1 when its pointer was not found
}

// signalFrames returns the x86-64 signal frames in b, a view of process
// memory that starts at address base. A frame is recognized only when its
// XSAVE area is complete and consistent: 64-byte aligned; magic1, an
// extended_size of xstate_size + 4, an xstate_size in range and magic2 right
// after the area; xfeatures with x87 and SSE; an XSAVE header in standard
// format (xstate_bv a subset of xfeatures, xcomp_bv and the reserved bytes
// zero). Its general purpose registers are included when the pointer to the
// XSAVE area is found in the struct sigcontext in front of it.
//
// Why the key scan needs this (issue #152): the control plane loads the
// PKCS#11 module in process. While the software token (SoftHSM2) runs C_Sign
// or C_GenerateKeyPair on a cgo thread, its keys pass through CPU registers;
// glibc's EVEX memcpy, for example, moves a 32-byte scalar through one of
// ymm16 to ymm31. Go code never uses those registers, so the value stays in
// the thread's register file after the call returns. Any signal delivered to
// that thread later (the Go runtime's preemption signal once it runs Go code
// again, a profiling signal, a child's SIGCHLD) makes the kernel save all
// registers in a frame on the thread's signal stack, which the Go runtime
// allocates in the Go heap and does not clear. The register residue of the
// token's own computation is accepted as a residual risk of a software token
// (ADR-0071); it is not a copy the control plane made, and with a hardware
// token the key never reaches the host's registers.
func signalFrames(b []byte, base uint64) []signalFrame {
	if runtime.GOARCH != "amd64" {
		return nil
	}
	le32 := func(i int) uint32 { return binary.LittleEndian.Uint32(b[i:]) }
	le64 := func(i int) uint64 { return binary.LittleEndian.Uint64(b[i:]) }
	var frames []signalFrame
	first := int((64 - base%64) % 64)
	for p := first; p+minXStateSize <= len(b); p += 64 {
		if le32(p+fpSWBytes) != fpXStateMagic1 {
			continue
		}
		ext, size, xfeatures := int(le32(p+fpSWBytes+4)), int(le32(p+fpSWBytes+16)), le64(p+fpSWBytes+8)
		if size < minXStateSize || size > maxXStateSize || ext != size+4 ||
			p+size+4 > len(b) || le32(p+size) != fpXStateMagic2 || xfeatures&3 != 3 {
			continue
		}
		if le64(p+xsaveHeader)&^xfeatures != 0 || le64(p+xsaveHeader+8) != 0 ||
			!allZero(b[p+xsaveHeader+16:p+xsaveHeader+64]) {
			continue
		}
		f := signalFrame{fp: p, size: size, xfeatures: xfeatures, gprs: -1}
		for q := p - 8; q >= sigcontextFPState && q >= p-1024; q -= 8 {
			if le64(q) == base+uint64(p) {
				f.gprs = q - sigcontextFPState
				break
			}
		}
		frames = append(frames, f)
	}
	return frames
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// registerSlot returns the frame whose register contents hold the whole
// 32-byte window at offset i: its general purpose registers or one vector
// register slot of a state component the frame has.
func registerSlot(frames []signalFrame, i int) (signalFrame, bool) {
	in := func(start, size int) bool { return i >= start && i+32 <= start+size }
	for _, f := range frames {
		if f.gprs >= 0 && in(f.gprs, sigcontextGPRs) {
			return f, true
		}
		for _, s := range xsaveSlots {
			if f.xfeatures&(1<<s.feature) != 0 && s.off+s.size <= f.size && in(f.fp+s.off, s.size) {
				return f, true
			}
		}
	}
	return signalFrame{}, false
}

// frameHit is a raw key found in a register slot of a signal frame.
type frameHit struct {
	finding string
	size    int // xstate_size of the frame
}

// scanMemory is scan for process memory. b is a view of memory starting at
// address base; its first lead bytes are context in front of the region
// (for recognizing a signal frame that starts there) and are not scanned.
// Raw windows are tested at 8-byte alignment and only where they start in
// the first span bytes of the region; later ones belong to the next region,
// which overlaps this one. In an anonymous mapping (anon), raw keys in a
// register slot of a signal frame go to inFrames instead of found. sizes
// lists the xstate_size of every frame whose XSAVE area starts in the
// region's span, so the caller can tell the machine's frame size.
func (k *keyScanner) scanMemory(b []byte, base uint64, lead, span int, anon bool) (found []string, inFrames []frameHit, sizes []int) {
	var frames []signalFrame
	if anon {
		frames = signalFrames(b, base)
		for _, f := range frames {
			if f.fp >= lead && f.fp < lead+span {
				sizes = append(sizes, f.size)
			}
		}
	}
	region := b[lead:]
	found = k.scanStructured(region)
	raw := region[:min(len(region), span+31)]
	found = append(found, k.scanRaw(raw, 8, func(i int, f string) bool {
		if fr, ok := registerSlot(frames, lead+i); ok {
			inFrames = append(inFrames, frameHit{finding: f, size: fr.size})
			return true
		}
		return false
	})...)
	for _, d := range decodedRuns(region) {
		for _, f := range append(k.scanStructured(d), k.scanRaw(d, 1, nil)...) {
			found = append(found, "encoded: "+f)
		}
	}
	return found, inFrames, sizes
}

// mappingName returns the name of a /proc/self/maps line split into fields:
// the path, a pseudo name such as [heap], or a label such as "[anon: Go:
// heap]" that contains spaces (Go 1.25 and later name their mappings with
// PR_SET_VMA_ANON_NAME where the kernel supports it); "" for none.
func mappingName(fields []string) string {
	if len(fields) < 6 {
		return ""
	}
	return strings.Join(fields[5:], " ")
}

// anonymousMapping reports whether a mapping with this name is anonymous
// memory: unnamed, or named by its owner with an "[anon:" label, like the
// Go heap with the goroutine and signal stacks.
func anonymousMapping(name string) bool {
	return name == "" || strings.HasPrefix(name, "[anon:")
}

// settleFrames decides the raw keys found in signal frames once the whole
// process is scanned. All signal frames of a process have the size the
// kernel uses on this machine, so the most frequent size among the
// recognized frames is taken as the machine's; a hit in a frame of any other
// size is reported as found. A frame larger than the kernel's bound
// (maxSize, from AT_MINSIGSTKSZ; 0 when unknown) is not counted. It returns
// the hits reported as found, those that stay exempt and the machine size
// (0 when no frame was recognized).
func settleFrames(hits []frameHit, sizes []int, maxSize int) (found, exempt []string, machine int) {
	count := map[int]int{}
	for _, s := range sizes {
		if maxSize > 0 && s+4 > maxSize {
			continue
		}
		count[s]++
		if count[s] > count[machine] || count[s] == count[machine] && s < machine {
			machine = s
		}
	}
	for _, h := range hits {
		if h.size == machine {
			exempt = append(exempt, h.finding)
		} else {
			found = append(found, h.finding+" (in a signal frame of "+strconv.Itoa(h.size)+" bytes, not the machine's "+strconv.Itoa(machine)+")")
		}
	}
	return found, exempt, machine
}

// derAt returns the DER element starting at b[i] if its header is valid.
func derAt(b []byte, i int) []byte {
	if i < 0 || i+2 > len(b) || b[i] != 0x30 {
		return nil
	}
	l, hdr := int(b[i+1]), 2
	switch {
	case l == 0x81 && i+3 <= len(b):
		l, hdr = int(b[i+2]), 3
	case l == 0x82 && i+4 <= len(b):
		l, hdr = int(b[i+2])<<8|int(b[i+3]), 4
	case l >= 0x80:
		return nil
	}
	if i+hdr+l > len(b) {
		return nil
	}
	return b[i : i+hdr+l]
}

// scanStructured finds PKCS#8, SEC 1 and PEM encodings and raw keys behind
// a DER OCTET STRING header.
func (k *keyScanner) scanStructured(b []byte) []string {
	var found []string
	try := func(off int, der []byte) {
		if der == nil {
			return
		}
		if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
			if s, ok := key.(crypto.Signer); ok && k.matchesPublic(s.Public()) {
				found = append(found, "PKCS#8 at "+strconv.Itoa(off))
			}
		}
		if key, err := x509.ParseECPrivateKey(der); err == nil && k.matchesPublic(key.Public()) {
			found = append(found, "SEC 1 at "+strconv.Itoa(off))
		}
	}
	// PKCS#8: SEQUENCE { INTEGER 0, SEQUENCE ... }; SEC 1: SEQUENCE
	// { INTEGER 1, OCTET STRING ... }.
	for _, marker := range [][]byte{{0x02, 0x01, 0x00, 0x30}, {0x02, 0x01, 0x01, 0x04}} {
		for i := 0; ; {
			j := bytes.Index(b[i:], marker)
			if j < 0 {
				break
			}
			at := i + j
			for _, back := range []int{2, 3, 4} {
				try(at-back, derAt(b, at-back))
			}
			i = at + 1
		}
	}
	for i := 0; ; {
		j := bytes.Index(b[i:], []byte{0x04, 0x20})
		if j < 0 || i+j+34 > len(b) {
			break
		}
		at := i + j
		if m := k.matchesScalar(b[at+2 : at+34]); m != "" {
			found = append(found, m+": DER OCTET STRING at "+strconv.Itoa(at))
		}
		i = at + 1
	}
	for rest := b; ; {
		j := bytes.Index(rest, []byte("-----BEGIN "))
		if j < 0 {
			break
		}
		blk, r := pem.Decode(rest[j:])
		if blk == nil {
			rest = rest[j+1:]
			continue
		}
		try(0, blk.Bytes)
		rest = r
	}
	return found
}

func isB64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// decodedRuns returns the decodings of every base64, base64url (padded or
// not) run of at least 43 characters and every hex run of at least 64
// characters in b. Base64 runs are tried at the four possible quantum
// offsets, so a run that starts inside a longer token is still decoded.
func decodedRuns(b []byte) [][]byte {
	var out [][]byte
	for i := 0; i < len(b); {
		if !isB64(b[i]) {
			i++
			continue
		}
		j := i
		for j < len(b) && isB64(b[j]) {
			j++
		}
		run := b[i:j]
		if len(run) >= 43 {
			for off := range 4 {
				r := strings.NewReplacer("-", "+", "_", "/").Replace(string(run[off:]))
				if len(r)%4 == 1 {
					r = r[:len(r)-1]
				}
				if d, err := base64.RawStdEncoding.DecodeString(r); err == nil && len(d) >= 32 {
					out = append(out, d)
				}
			}
		}
		// Hex runs are a subset of base64 characters.
		for h := i; h < j; {
			if !isHex(b[h]) {
				h++
				continue
			}
			e := h
			for e < j && isHex(b[e]) {
				e++
			}
			if e-h >= 64 {
				for off := range 2 {
					seg := b[h+off : e]
					if d, err := hex.DecodeString(string(seg[:len(seg)&^1])); err == nil {
						out = append(out, d)
					}
				}
			}
			h = e
		}
		i = j
	}
	return out
}

// scan returns a description of every key of the set found in a small or
// medium input (database rows, environment, files): structured, encoded and
// raw forms at every offset.
func (k *keyScanner) scan(b []byte) []string {
	found := k.scanStructured(b)
	found = append(found, k.scanRaw(b, 1, nil)...)
	for _, d := range decodedRuns(b) {
		for _, f := range append(k.scanStructured(d), k.scanRaw(d, 1, nil)...) {
			found = append(found, "encoded: "+f)
		}
	}
	return found
}

// scanDatabase dumps every row of every table in the public schema as text
// (bytea as hex, which is decoded) and scans it.
func (k *keyScanner) scanDatabase(ctx context.Context, db *pgxpool.Pool) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`)
	if err != nil {
		return nil, err
	}
	var tables []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		tables = append(tables, t)
	}
	rows.Close()
	var found []string
	for _, t := range tables {
		r, err := db.Query(ctx, `SELECT x::text FROM `+quoteIdent(t)+` x`)
		if err != nil {
			return nil, err
		}
		for r.Next() {
			var s string
			if err := r.Scan(&s); err != nil {
				r.Close()
				return nil, err
			}
			buf := []byte(s)
			// Decode \x... hex runs (bytea) next to the raw text.
			for _, part := range strings.Split(s, `\\x`) {
				end := 0
				for end < len(part) && strings.ContainsRune("0123456789abcdef", rune(part[end])) {
					end++
				}
				if dec, err := hex.DecodeString(part[:end&^1]); err == nil {
					buf = append(buf, dec...)
				}
			}
			for _, f := range k.scan(buf) {
				found = append(found, t+": "+f)
			}
		}
		r.Close()
	}
	return found, nil
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

// TestKeyScannerFindsSoftwareKeys is the positive control of the key
// material scan (FR-CRT-04): software P-256 and Ed25519 keys are found in
// PKCS#8, SEC 1, PEM and raw form, base64, base64url and hex encoded, and
// in the environment; keys not in the set are ignored. The live-object
// memory control is TestKeyScannerFindsLiveSoftwareKeys (pkcs11 tag, run by
// make test-pkcs11 without the race detector).
func TestKeyScannerFindsSoftwareKeys(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k := newKeyScanner(&ec.PublicKey, edPub)

	p8, _ := x509.MarshalPKCS8PrivateKey(ec)
	sec1, _ := x509.MarshalECPrivateKey(ec)
	edP8, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	otherP8, _ := x509.MarshalPKCS8PrivateKey(other)
	d, _ := ec.Bytes()
	revD := slices.Clone(d)
	slices.Reverse(revD)
	for name, b := range map[string][]byte{
		"pkcs8":          append([]byte("noise"), p8...),
		"sec1":           append(append([]byte{1, 2, 3}, sec1...), 9),
		"ed25519 pkcs8":  edP8,
		"pem":            pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}),
		"der raw scalar": append([]byte{0x04, 0x20}, d...),
		"bare scalar":    append([]byte("xx"), d...),
		"reversed":       append([]byte("x"), revD...),
		"bare seed":      append([]byte("y"), edPriv.Seed()...),
		"seed||public":   append([]byte("zzz"), edPriv...),
		"base64 pkcs8":   []byte(`{"k":"` + base64.StdEncoding.EncodeToString(p8) + `"}`),
		"base64url raw":  []byte("A=" + base64.RawURLEncoding.EncodeToString(sec1) + ";"),
		"base64 seed":    []byte("SEED " + base64.StdEncoding.EncodeToString(edPriv.Seed())),
		"hex pkcs8":      []byte("key=" + hex.EncodeToString(p8)),
		"hex scalar":     []byte(`"` + strings.ToUpper(hex.EncodeToString(d)) + `"`),
	} {
		if len(k.scan(b)) == 0 {
			t.Errorf("%s: key not found", name)
		}
	}
	if f := k.scan(append(otherP8, []byte(base64.StdEncoding.EncodeToString(otherP8))...)); len(f) != 0 {
		t.Errorf("unrelated key reported: %v", f)
	}

	// Environment path: a base64 key in a variable.
	t.Setenv("ZERORAY_SCAN_CONTROL", base64.StdEncoding.EncodeToString(p8))
	if len(k.scan([]byte(strings.Join(os.Environ(), "\n")))) == 0 {
		t.Error("base64 key in the environment not found")
	}

}

// TestKeyScannerFindsKeyInDatabase is the database positive control of the
// key material scan (FR-CRT-04).
func TestKeyScannerFindsKeyInDatabase(t *testing.T) {
	db := testDB(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := db.Exec(ctx, `CREATE TABLE scan_control (id int, blob bytea, txt text)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO scan_control VALUES (1, $1, 'x')`, p8); err != nil {
		t.Fatal(err)
	}
	found, err := newKeyScanner(&key.PublicKey).scanDatabase(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("key stored as bytea not found by the database scan")
	}
}

// TestKeyScannerSignalFrames covers FR-CRT-04 (issue #152, ADR-0071): a raw
// key in a register slot of a complete x86-64 signal frame (general purpose
// registers, XMM, YMM and ZMM state) is told apart from the same key
// anywhere else: outside the frame, in the non-register parts of the XSAVE
// area, in a frame with inconsistent markers or header, in a mapping that is
// not anonymous, or in a frame that does not have the machine's size.
func TestKeyScannerSignalFrames(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("signal frame layout is implemented for amd64 only")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := key.Bytes()
	k := newKeyScanner(&key.PublicKey)
	const (
		base = uint64(0x7a5c00000000)
		p    = 8192 // XSAVE area
		size = 2816 // AVX-512 frame size
		ptr  = p - 128
		gprs = ptr - sigcontextFPState
	)
	type frameOpts struct {
		magic2, ext, xfeatures, xstateBV, xcompBV uint64
	}
	good := frameOpts{magic2: fpXStateMagic2, ext: size + 4, xfeatures: 0x2e7, xstateBV: 0xe7}
	frame := func(o frameOpts) []byte {
		b := bytes.Repeat([]byte{0xa5, 0x5a, 0x3c, 0xc3}, 16<<10/4)
		le := binary.LittleEndian
		le.PutUint32(b[p+fpSWBytes:], fpXStateMagic1)
		le.PutUint32(b[p+fpSWBytes+4:], uint32(o.ext))
		le.PutUint64(b[p+fpSWBytes+8:], o.xfeatures)
		le.PutUint32(b[p+fpSWBytes+16:], size)
		le.PutUint64(b[p+xsaveHeader:], o.xstateBV)
		le.PutUint64(b[p+xsaveHeader+8:], o.xcompBV)
		clear(b[p+xsaveHeader+16 : p+xsaveHeader+64])
		le.PutUint32(b[p+size:], uint32(o.magic2))
		le.PutUint64(b[ptr:], base+p)
		return b
	}
	scan := func(b []byte, base uint64, lead int, anon bool) (found, exempt []string) {
		f, hits, sizes := k.scanMemory(b, base, lead, len(b)-lead, anon)
		// Two more frames of the machine size were seen elsewhere.
		more, exempt, _ := settleFrames(hits, append(sizes, size, size), 0)
		return append(f, more...), exempt
	}
	for name, at := range map[string]int{
		"Hi16_ZMM (ymm17)":          p + 1728,
		"legacy XMM (xmm2, xmm3)":   p + 192,
		"YMM_Hi128":                 p + 576,
		"ZMM_Hi256":                 p + 1152,
		"general purpose registers": gprs + 8,
		"last bytes of ZMM31":       p + 1664 + 1024 - 32,
	} {
		b := frame(good)
		copy(b[at:], d)
		if found, exempt := scan(b, base, 0, true); len(found) != 0 || len(exempt) != 1 {
			t.Errorf("%s: found %v, exempt %v; want exempt", name, found, exempt)
		}
	}
	// The frame starts in the context in front of the region (the lead of
	// scanMemory) and the key lies in the region.
	b := frame(good)
	copy(b[p+1728:], d)
	if found, exempt := scan(b, base, p+1024, true); len(found) != 0 || len(exempt) != 1 {
		t.Errorf("frame across the lead: found %v, exempt %v; want exempt", found, exempt)
	}
	bad := func(f func(*frameOpts)) frameOpts { o := good; f(&o); return o }
	for name, tc := range map[string]struct {
		at   int
		opts frameOpts
		anon bool
	}{
		"after the frame":            {at: p + size + 64, opts: good, anon: true},
		"in front of the frame":      {at: gprs - 64, opts: good, anon: true},
		"x87 registers":              {at: p + 32, opts: good, anon: true},
		"legacy padding":             {at: p + 424, opts: good, anon: true},
		"MPX and opmask area":        {at: p + 960, opts: good, anon: true},
		"sigcontext after the GPRs":  {at: gprs + 136, opts: good, anon: true},
		"ZMM slot without AVX-512":   {at: p + 1728, opts: bad(func(o *frameOpts) { o.xfeatures, o.xstateBV = 0x7, 0x7 }), anon: true},
		"broken end marker":          {at: p + 1728, opts: bad(func(o *frameOpts) { o.magic2 = 0 }), anon: true},
		"extended size mismatch":     {at: p + 1728, opts: bad(func(o *frameOpts) { o.ext = size }), anon: true},
		"xstate_bv not in xfeatures": {at: p + 1728, opts: bad(func(o *frameOpts) { o.xstateBV = 0x1ff }), anon: true},
		"compacted format":           {at: p + 1728, opts: bad(func(o *frameOpts) { o.xcompBV = 1 << 63 }), anon: true},
		"mapping not anonymous":      {at: p + 1728, opts: good, anon: false},
	} {
		b := frame(tc.opts)
		copy(b[tc.at:], d)
		if found, exempt := scan(b, base, 0, tc.anon); len(found) != 1 || len(exempt) != 0 {
			t.Errorf("%s: found %v, exempt %v; want found", name, found, exempt)
		}
	}
	b = frame(good)
	copy(b[p+1728:], d)
	if found, exempt := scan(b, base+8, 0, true); len(found) != 1 || len(exempt) != 0 {
		t.Errorf("misaligned area: found %v, exempt %v; want found", found, exempt)
	}
	// Right markers, but not the size of the machine's frames.
	f, hits, _ := k.scanMemory(b, base, 0, len(b), true)
	more, exempt, machine := settleFrames(hits, []int{size - 64, size - 64, size}, 0)
	if len(f)+len(more) != 1 || len(exempt) != 0 || machine != size-64 {
		t.Errorf("frame of another size: found %v %v, exempt %v, machine size %d", f, more, exempt, machine)
	}
	// Frames larger than the kernel's bound do not count.
	more, exempt, machine = settleFrames(hits, []int{size, size, size}, size)
	if len(more) != 1 || len(exempt) != 0 || machine != 0 {
		t.Errorf("frame above AT_MINSIGSTKSZ: found %v, exempt %v, machine size %d", more, exempt, machine)
	}
}

// TestKeyScannerMappingNames covers FR-CRT-04 (issue #152): mapping names
// with spaces, such as the Go runtime's "[anon: Go: heap]" labels, are read
// whole, and labelled anonymous memory counts as anonymous, so signal frames
// on Go signal stacks are recognized on kernels that show the labels.
func TestKeyScannerMappingNames(t *testing.T) {
	for line, want := range map[string]struct {
		name string
		anon bool
	}{
		"c000000000-c000400000 rw-p 00000000 00:00 0 ":                                             {"", true},
		"160732800000-160733000000 rw-p 00000000 00:00 0                    [anon: Go: heap]":      {"[anon: Go: heap]", true},
		"7f00-7f10 rw-p 00000000 00:00 0                          [anon:glibc: malloc arena]":      {"[anon:glibc: malloc arena]", true},
		"55d0-55e0 rw-p 00000000 00:00 0                          [heap]":                          {"[heap]", false},
		"7ffd-7ffe rw-p 00000000 00:00 0                          [stack]":                         {"[stack]", false},
		"7f20-7f30 rw-p 0002a000 08:01 1234                       /usr/lib/softhsm/libsofthsm2.so": {"/usr/lib/softhsm/libsofthsm2.so", false},
		"7f40-7f50 rw-p 00000000 08:01 99                         /tmp/a file with spaces":         {"/tmp/a file with spaces", false},
	} {
		name := mappingName(strings.Fields(line))
		if name != want.name || anonymousMapping(name) != want.anon {
			t.Errorf("%q: name %q anonymous %v; want %q %v", line, name, anonymousMapping(name), want.name, want.anon)
		}
	}
}
