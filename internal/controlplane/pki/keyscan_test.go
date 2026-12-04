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
// memory, raw keys inside the registers a signal frame saved are reported
// apart (signalFrameRegisters).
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
// sigcontext.h). When a signal interrupts a thread, the kernel saves the
// thread's registers on the signal stack: the general purpose registers in
// struct sigcontext and the FPU, SSE, AVX and AVX-512 registers in an XSAVE
// area ("fpstate", 64-byte aligned) that ends in a magic word.
const (
	fpXStateMagic1 = 0x46505853 // _fpx_sw_bytes.magic1, at fpstate+464
	fpXStateMagic2 = 0x46505845 // after the XSAVE area, at fpstate+xstate_size
	fpSWBytes      = 464        // offset of struct _fpx_sw_bytes in fpstate
	// Smallest XSAVE area: 512-byte legacy region and 64-byte header.
	minXStateSize = 512 + 64
	// Largest XSAVE area accepted (AVX-512 is about 2.7 KiB, AMX about 11 KiB).
	maxXStateSize = 16 << 10
	// struct sigcontext: fpstate pointer at offset 184; the
	// general purpose registers start at offset 0.
	sigcontextFPState = 184
)

// signalFrameRegisters returns the [start, end) offsets of the register save
// areas of x86-64 signal frames in b, a copy of process memory that starts at
// address base. A frame is recognized only when its XSAVE area is complete
// and consistent: 64-byte aligned, magic1 with extended_size = xstate_size +
// 4 in the software bytes and magic2 right after the area. The range starts
// at the frame's struct sigcontext when the pointer to the XSAVE area is
// found in front of it, else at the XSAVE area.
//
// Why the key scan needs this (issue #152): the control plane loads the
// PKCS#11 module in process. A software token (SoftHSM2) computes with its
// keys in CPU registers while it runs C_Sign or C_GenerateKeyPair on a cgo
// thread, and glibc and OpenSSL move 32-byte values through one SIMD
// register (an EVEX memcpy uses ymm16 to ymm31). When a signal reaches that
// thread (for example the Go runtime's preemption signal during garbage
// collection), the kernel saves those registers on the thread's signal
// stack, which the Go runtime allocates in the Go heap and does not clear
// afterwards. The saved register file of the token's own computation is
// therefore not a copy the control plane made; with a hardware token the key
// never reaches the host's registers at all.
func signalFrameRegisters(b []byte, base uint64) [][2]int {
	if runtime.GOARCH != "amd64" {
		return nil
	}
	le32 := func(i int) uint32 { return binary.LittleEndian.Uint32(b[i:]) }
	var frames [][2]int
	first := int((64 - base%64) % 64)
	for p := first; p+fpSWBytes+24 <= len(b); p += 64 {
		if le32(p+fpSWBytes) != fpXStateMagic1 {
			continue
		}
		ext, size := int(le32(p+fpSWBytes+4)), int(le32(p+fpSWBytes+16))
		if size < minXStateSize || size > maxXStateSize || ext != size+4 ||
			p+size+4 > len(b) || le32(p+size) != fpXStateMagic2 {
			continue
		}
		start := p
		for q := p - 8; q >= sigcontextFPState && q >= p-1024; q -= 8 {
			if binary.LittleEndian.Uint64(b[q:]) == base+uint64(p) {
				start = q - sigcontextFPState
				break
			}
		}
		frames = append(frames, [2]int{start, p + size + 4})
	}
	return frames
}

// inFrame reports whether the 32-byte window at offset i lies inside one of
// frames.
func inFrame(frames [][2]int, i int) bool {
	for _, f := range frames {
		if i >= f[0] && i+32 <= f[1] {
			return true
		}
	}
	return false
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

// TestKeyScannerSignalFrames covers FR-CRT-04 (issue #152): a raw key inside
// the registers of a complete x86-64 signal frame (general purpose registers
// and XSAVE area) is told apart from the same key anywhere else, and a frame
// with a broken end marker or a misaligned XSAVE area is not recognized.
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
		size = 2816 // AVX-512 XSAVE area
		ptr  = p - 128
	)
	frame := func(magic2 uint32) []byte {
		b := bytes.Repeat([]byte{0xa5, 0x5a, 0x3c, 0xc3}, 16<<10/4)
		binary.LittleEndian.PutUint32(b[p+fpSWBytes:], fpXStateMagic1)
		binary.LittleEndian.PutUint32(b[p+fpSWBytes+4:], size+4)
		binary.LittleEndian.PutUint32(b[p+fpSWBytes+16:], size)
		binary.LittleEndian.PutUint32(b[p+size:], magic2)
		binary.LittleEndian.PutUint64(b[ptr:], base+p)
		return b
	}
	scan := func(b []byte, base uint64) (found, inFrames []string) {
		frames := signalFrameRegisters(b, base)
		found = k.scanRaw(b, 8, func(i int, f string) bool {
			if inFrame(frames, i) {
				inFrames = append(inFrames, f)
				return true
			}
			return false
		})
		return found, inFrames
	}
	for name, at := range map[string]int{
		"ymm17 in the AVX-512 area":    p + 1728,
		"xmm2 in the legacy area":      p + 192,
		"general purpose registers":    ptr - sigcontextFPState + 8,
		"last bytes of the XSAVE area": p + size - 32,
	} {
		b := frame(fpXStateMagic2)
		copy(b[at:], d)
		if found, inFrames := scan(b, base); len(found) != 0 || len(inFrames) != 1 {
			t.Errorf("%s: found %v, in frames %v; want only in frames", name, found, inFrames)
		}
	}
	for name, tc := range map[string]struct {
		at     int
		magic2 uint32
		base   uint64
	}{
		"after the frame":       {at: p + size + 64, magic2: fpXStateMagic2, base: base},
		"in front of the frame": {at: ptr - sigcontextFPState - 64, magic2: fpXStateMagic2, base: base},
		"broken end marker":     {at: p + 1728, magic2: 0, base: base},
		"misaligned area":       {at: p + 1728, magic2: fpXStateMagic2, base: base + 8},
	} {
		b := frame(tc.magic2)
		copy(b[tc.at:], d)
		if found, inFrames := scan(b, tc.base); len(found) != 1 || len(inFrames) != 0 {
			t.Errorf("%s: found %v, in frames %v; want found", name, found, inFrames)
		}
	}
}
