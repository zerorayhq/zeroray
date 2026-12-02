package api

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// This file checks the IF-10 recording format (api/spec/recording.md) on the
// two synthetic sample recordings in api/spec/testdata/recording/, and the
// chunk encryption vectors next to them.
//
// Regenerate the samples and vectors with:
//
//	go test ./api -run TestRecordingSamples -args -update-recording-vectors

var updateRecordingVectors = flag.Bool("update-recording-vectors", false, "rewrite api/spec/testdata/recording/")

const (
	recDir          = "spec/testdata/recording"
	recMaxChunk     = 4 * 1024 * 1024
	recMaxChunkSpan = 5000 // milliseconds
	recAADPrefix    = "zeroray/recording/v1"
	recTestKeyLabel = "zeroray TEST-ONLY recording key: "
	recFormat       = "1"
)

// guacInstr is one parsed Guacamole instruction.
type guacInstr struct {
	opcode string
	args   []string
	raw    string
}

// parseGuac parses a complete sequence of Guacamole instructions. Element
// lengths count Unicode code points.
func recParseGuac(s string) ([]guacInstr, error) {
	var out []guacInstr
	for pos := 0; pos < len(s); {
		start := pos
		var elems []string
		for {
			dot := strings.IndexByte(s[pos:], '.')
			if dot <= 0 {
				return nil, fmt.Errorf("offset %d: missing length", pos)
			}
			n, err := strconv.Atoi(s[pos : pos+dot])
			if err != nil || n < 0 {
				return nil, fmt.Errorf("offset %d: bad length", pos)
			}
			pos += dot + 1
			end := pos
			for i := 0; i < n; i++ {
				if end >= len(s) {
					return nil, fmt.Errorf("offset %d: element truncated", pos)
				}
				_, size := utf8.DecodeRuneInString(s[end:])
				end += size
			}
			elems = append(elems, s[pos:end])
			pos = end
			if pos >= len(s) {
				return nil, fmt.Errorf("offset %d: unterminated instruction", start)
			}
			term := s[pos]
			pos++
			if term == ';' {
				break
			}
			if term != ',' {
				return nil, fmt.Errorf("offset %d: unexpected %q", pos-1, term)
			}
		}
		out = append(out, guacInstr{opcode: elems[0], args: elems[1:], raw: s[start:pos]})
	}
	return out, nil
}

func recGuac(opcode string, args ...string) string {
	var b strings.Builder
	for i, e := range append([]string{opcode}, args...) {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(utf8.RuneCountInString(e)))
		b.WriteByte('.')
		b.WriteString(e)
	}
	b.WriteByte(';')
	return b.String()
}

// recordedServerOpcodes lists the server instructions the samples use; the
// format allows any server instruction, this list only guards the samples
// against typos.
var recordedServerOpcodes = map[string]bool{
	"size": true, "rect": true, "cfill": true, "img": true, "blob": true, "end": true,
	"copy": true, "cursor": true, "mouse": true, "name": true, "sync": true,
}

type recHeader struct {
	recordingID, sessionID, applicationID, userID, protocol, mode string
	started                                                       time.Time
}

// checkRecording applies the format rules of recording.md section 2.
func recCheck(data []byte) (*recHeader, []guacInstr, error) {
	if !utf8.Valid(data) {
		return nil, nil, errors.New("not UTF-8")
	}
	ins, err := recParseGuac(string(data))
	if err != nil {
		return nil, nil, err
	}
	if len(ins) < 3 {
		return nil, nil, errors.New("too short")
	}
	h := ins[0]
	if h.opcode != "zeroray-recording-header" || len(h.args) != 8 || h.args[0] != recFormat {
		return nil, nil, fmt.Errorf("first instruction %q is not a version %s header", h.raw, recFormat)
	}
	hdr := &recHeader{recordingID: h.args[1], sessionID: h.args[2], applicationID: h.args[3], userID: h.args[4], protocol: h.args[5], mode: h.args[6]}
	for _, id := range []string{hdr.recordingID, hdr.sessionID, hdr.applicationID, hdr.userID} {
		if !grantUUIDPattern.MatchString(id) {
			return nil, nil, fmt.Errorf("header: bad UUID %q", id)
		}
	}
	switch hdr.protocol {
	case "rdp", "vnc", "ssh", "telnet":
	default:
		return nil, nil, fmt.Errorf("header: protocol %q", hdr.protocol)
	}
	if hdr.mode != "on" && hdr.mode != "required" {
		return nil, nil, fmt.Errorf("header: mode %q", hdr.mode)
	}
	if hdr.started, err = time.Parse("2006-01-02T15:04:05.000Z", h.args[7]); err != nil {
		return nil, nil, fmt.Errorf("header: start time: %w", err)
	}
	last := ins[len(ins)-1]
	if last.opcode != "zeroray-recording-end" || len(last.args) != 2 {
		return nil, nil, errors.New("last instruction is not zeroray-recording-end")
	}
	ended, err := time.Parse("2006-01-02T15:04:05.000Z", last.args[1])
	if err != nil {
		return nil, nil, fmt.Errorf("end time: %w", err)
	}
	prevTS := int64(-1)
	syncs := 0
	for i, in := range ins[1 : len(ins)-1] {
		switch {
		case in.opcode == "" || in.opcode == "nop":
			return nil, nil, fmt.Errorf("instruction %d: %q must not be recorded", i+1, in.opcode)
		case strings.HasPrefix(in.opcode, "zeroray-"):
			return nil, nil, fmt.Errorf("instruction %d: control instruction %q inside the recording", i+1, in.opcode)
		case in.opcode == "sync":
			if len(in.args) != 1 {
				return nil, nil, fmt.Errorf("instruction %d: sync needs one argument", i+1)
			}
			ts, err := strconv.ParseInt(in.args[0], 10, 64)
			if err != nil || ts < 0 || ts < prevTS {
				return nil, nil, fmt.Errorf("instruction %d: sync timestamp %q not a non-decreasing offset", i+1, in.args[0])
			}
			prevTS = ts
			syncs++
		case in.opcode == "key":
			if len(in.args) != 2 || (in.args[1] != "0" && in.args[1] != "1") {
				return nil, nil, fmt.Errorf("instruction %d: bad key input %q", i+1, in.raw)
			}
		case in.opcode == "mouse" && len(in.args) == 3:
			// browser input: x, y, button mask
		case !recordedServerOpcodes[in.opcode]:
			return nil, nil, fmt.Errorf("instruction %d: unexpected opcode %q in sample", i+1, in.opcode)
		}
	}
	if syncs == 0 {
		return nil, nil, errors.New("no frame group")
	}
	if ins[len(ins)-2].opcode != "sync" {
		return nil, nil, errors.New("the instruction before zeroray-recording-end must close a frame group")
	}
	if got := ended.Sub(hdr.started).Milliseconds(); got < prevTS {
		return nil, nil, fmt.Errorf("end time %d ms after start is before the last sync %d", got, prevTS)
	}
	return hdr, ins, nil
}

// ---- encryption ----

func recNonce(seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

func recAAD(recordingID string, seq uint64) ([]byte, error) {
	id, err := hex.DecodeString(strings.ReplaceAll(recordingID, "-", ""))
	if err != nil || len(id) != 16 {
		return nil, fmt.Errorf("bad recording ID %q", recordingID)
	}
	aad := append([]byte(recAADPrefix), id...)
	return binary.BigEndian.AppendUint64(aad, seq), nil
}

func recGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type recChunk struct {
	Sequence        uint64 `json:"sequence"`
	PlaintextSHA256 string `json:"plaintext_sha256"`
	Ciphertext      string `json:"ciphertext_base64"`
}

type recVectors struct {
	Warning         string     `json:"warning"`
	Recording       string     `json:"recording"`
	RecordingID     string     `json:"recording_id"`
	KeyHex          string     `json:"key_hex"`
	Chunks          []recChunk `json:"chunks"`
	FinalChunkCount int        `json:"final_chunk_count"`
	ChunkListSHA256 string     `json:"chunk_list_sha256"`
}

// splitChunks applies the chunking rule of recording.md section 3, using the
// recorded sync offsets as the clock.
func recSplitChunks(ins []guacInstr) [][]byte {
	var chunks [][]byte
	var cur []byte
	chunkStart := int64(-1)
	now := int64(0)
	for _, in := range ins {
		if len(cur) > 0 && (len(cur)+len(in.raw) > recMaxChunk || now-chunkStart >= recMaxChunkSpan) {
			chunks = append(chunks, cur)
			cur = nil
		}
		if len(cur) == 0 {
			chunkStart = now
		}
		cur = append(cur, in.raw...)
		if in.opcode == "sync" {
			now, _ = strconv.ParseInt(in.args[0], 10, 64)
		}
	}
	if len(cur) > 0 {
		chunks = append(chunks, cur)
	}
	return chunks
}

func buildRecVectors(name string, data []byte) ([]byte, error) {
	hdr, ins, err := recCheck(data)
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256([]byte(recTestKeyLabel + name))
	aead, err := recGCM(key[:])
	if err != nil {
		return nil, err
	}
	v := recVectors{
		Warning:     "TEST ONLY. The key is derived from a public label and must never be used outside tests.",
		Recording:   name,
		RecordingID: hdr.recordingID,
		KeyHex:      hex.EncodeToString(key[:]),
	}
	list := sha256.New()
	for i, c := range recSplitChunks(ins) {
		aad, err := recAAD(hdr.recordingID, uint64(i))
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256(c)
		list.Write(h[:])
		v.Chunks = append(v.Chunks, recChunk{
			Sequence:        uint64(i),
			PlaintextSHA256: hex.EncodeToString(h[:]),
			Ciphertext:      base64.StdEncoding.EncodeToString(aead.Seal(nil, recNonce(uint64(i)), c, aad)),
		})
	}
	v.FinalChunkCount = len(v.Chunks)
	v.ChunkListSHA256 = hex.EncodeToString(list.Sum(nil))
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ---- sample generator ----

// Fixed tiny PNG images (an 8x16 glyph and a 16x16 tile), embedded as text so
// the samples do not change when an image encoder changes.
const (
	sampleGlyphPNG = "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAQCAAAAAAO4WGhAAAAGElEQVR4nGK6w8AAQej0HYY76EJ0kAIMAFTaJPfKtnaWAAAAAElFTkSuQmCC"
	sampleTilePNG  = "iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAAAAAA6mKC9AAAAI0lEQVR4nGJawMCAhkjlE6GEYQFBIUJ8IpQwLCAoRIi/ADAAktQ1w+IbPdsAAAAASUVORK5CYII="
)

func recTypeKeys(b *strings.Builder, text string) {
	for _, r := range text {
		ks := strconv.Itoa(int(r))
		if r == '\n' {
			ks = "65293" // Return
		}
		b.WriteString(recGuac("key", ks, "1"))
		b.WriteString(recGuac("key", ks, "0"))
	}
}

func generateSSHSample() []byte {
	var b strings.Builder
	b.WriteString(recGuac("zeroray-recording-header", recFormat,
		"0193a6f1-1000-7000-8000-0000000000e1", "0193a6f0-0000-7000-8000-00000000d001",
		"0193a6f0-0000-7000-8000-00000000a002", "0193a6f0-0000-7000-8000-00000000e001",
		"ssh", "required", "2026-11-23T10:01:00.250Z"))
	b.WriteString(recGuac("name", "ssh-bastion"))
	b.WriteString(recGuac("size", "0", "1024", "768"))
	b.WriteString(recGuac("rect", "0", "0", "0", "1024", "768"))
	b.WriteString(recGuac("cfill", "14", "0", "0", "0", "0", "255"))
	b.WriteString(recGuac("sync", "0"))
	glyph := sampleGlyphPNG
	t := 0
	stream := 1
	line := 0
	for _, cmd := range []string{"whoami\n", "uname -a\n", "ls -l /srv\n", "exit\n"} {
		for _, r := range cmd {
			t += 180
			var k strings.Builder
			recTypeKeys(&k, string(r))
			b.WriteString(k.String())
			if r == '\n' {
				line++
				continue
			}
			s := strconv.Itoa(stream)
			b.WriteString(recGuac("img", s, "14", "0", "image/png", strconv.Itoa(8*(t/180%120)), strconv.Itoa(16*line)))
			b.WriteString(recGuac("blob", s, glyph))
			b.WriteString(recGuac("end", s))
			b.WriteString(recGuac("sync", strconv.Itoa(t)))
			stream = stream%8 + 1
		}
		// command output: a block of rendered rows
		t += 400
		line += 2
		b.WriteString(recGuac("rect", "0", "0", strconv.Itoa(16*line), "1024", "32"))
		b.WriteString(recGuac("cfill", "14", "0", "200", "200", "200", "255"))
		b.WriteString(recGuac("sync", strconv.Itoa(t)))
	}
	t += 120
	b.WriteString(recGuac("sync", strconv.Itoa(t)))
	end := time.Date(2026, 11, 23, 10, 1, 0, 250e6, time.UTC).Add(time.Duration(t+80) * time.Millisecond)
	b.WriteString(recGuac("zeroray-recording-end", "user_disconnect", end.Format("2006-01-02T15:04:05.000Z")))
	return []byte(b.String())
}

func generateVNCSample() []byte {
	var b strings.Builder
	b.WriteString(recGuac("zeroray-recording-header", recFormat,
		"0193a6f1-1000-7000-8000-0000000000e2", "0193a6f0-0000-7000-8000-00000000d002",
		"0193a6f0-0000-7000-8000-00000000a003", "0193a6f0-0000-7000-8000-00000000e002",
		"vnc", "on", "2026-11-23T11:00:00.000Z"))
	b.WriteString(recGuac("name", "vnc-desktop"))
	b.WriteString(recGuac("size", "0", "800", "600"))
	b.WriteString(recGuac("rect", "0", "0", "0", "800", "600"))
	b.WriteString(recGuac("cfill", "14", "0", "40", "60", "90", "255"))
	b.WriteString(recGuac("cursor", "0", "0", "-1", "0", "0", "11", "16"))
	b.WriteString(recGuac("sync", "0"))
	tile := sampleTilePNG
	t := 0
	x, y := 100, 100
	for step := 0; step < 30; step++ {
		t += 250
		x += 15
		y += 8
		mask := "0"
		if step == 12 || step == 25 {
			mask = "1"
		}
		b.WriteString(recGuac("mouse", strconv.Itoa(x), strconv.Itoa(y), mask))
		b.WriteString(recGuac("mouse", strconv.Itoa(x), strconv.Itoa(y)))
		if step%3 == 0 {
			b.WriteString(recGuac("img", "1", "14", "0", "image/png", strconv.Itoa(x), strconv.Itoa(y)))
			b.WriteString(recGuac("blob", "1", tile))
			b.WriteString(recGuac("end", "1"))
		}
		if step == 13 {
			b.WriteString(recGuac("copy", "0", "100", "100", "200", "120", "12", "0", "300", "200"))
			recTypeKeys(&b, "ok\n")
		}
		b.WriteString(recGuac("sync", strconv.Itoa(t)))
	}
	end := time.Date(2026, 11, 23, 11, 0, 0, 0, time.UTC).Add(time.Duration(t+40) * time.Millisecond)
	b.WriteString(recGuac("zeroray-recording-end", "target_closed", end.Format("2006-01-02T15:04:05.000Z")))
	return []byte(b.String())
}

// TestRecordingSamples checks the IF-10 samples and chunk vectors (FR-REC-03,
// FR-ACC-08): both samples follow the format rules, the chunk split follows
// the 4 MiB / 5 s rule, every chunk decrypts with the documented nonce and
// AAD, and the plaintext hashes and chunk-list hash match.
func TestRecordingSamples(t *testing.T) {
	samples := map[string][]byte{
		"ssh-sample.guac": generateSSHSample(),
		"vnc-sample.guac": generateVNCSample(),
	}
	for name, gen := range samples {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(recDir, name)
			vecPath := strings.TrimSuffix(path, ".guac") + ".chunks.json"
			if *updateRecordingVectors {
				vec, err := buildRecVectors(name, gen)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(recDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, gen, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(vecPath, vec, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run with -args -update-recording-vectors)", err)
			}
			if !bytes.Equal(data, gen) {
				t.Fatalf("%s is not reproducible from the generator", path)
			}
			hdr, ins, err := recCheck(data)
			if err != nil {
				t.Fatal(err)
			}

			vdata, err := os.ReadFile(vecPath)
			if err != nil {
				t.Fatal(err)
			}
			var v recVectors
			if err := json.Unmarshal(vdata, &v); err != nil {
				t.Fatal(err)
			}
			if v.RecordingID != hdr.recordingID {
				t.Fatalf("vector recording ID %s, header %s", v.RecordingID, hdr.recordingID)
			}
			key, _ := hex.DecodeString(v.KeyHex)
			aead, err := recGCM(key)
			if err != nil {
				t.Fatal(err)
			}
			if len(v.Chunks) < 2 || v.FinalChunkCount != len(v.Chunks) {
				t.Fatalf("want at least two chunks and a matching final count, have %d/%d", len(v.Chunks), v.FinalChunkCount)
			}
			var joined []byte
			list := sha256.New()
			for i, c := range v.Chunks {
				if c.Sequence != uint64(i) {
					t.Fatalf("chunk %d has sequence %d", i, c.Sequence)
				}
				ct, err := base64.StdEncoding.DecodeString(c.Ciphertext)
				if err != nil {
					t.Fatal(err)
				}
				aad, err := recAAD(v.RecordingID, c.Sequence)
				if err != nil {
					t.Fatal(err)
				}
				pt, err := aead.Open(nil, recNonce(c.Sequence), ct, aad)
				if err != nil {
					t.Fatalf("chunk %d: %v", i, err)
				}
				if _, err := aead.Open(nil, recNonce(c.Sequence+1), ct, aad); err == nil {
					t.Fatalf("chunk %d opens with the wrong nonce", i)
				}
				if wrongAAD, _ := recAAD(v.RecordingID, c.Sequence+1); wrongAAD != nil {
					if _, err := aead.Open(nil, recNonce(c.Sequence), ct, wrongAAD); err == nil {
						t.Fatalf("chunk %d opens with the wrong sequence in the AAD", i)
					}
				}
				if len(pt) == 0 || len(pt) > recMaxChunk {
					t.Fatalf("chunk %d: %d bytes", i, len(pt))
				}
				h := sha256.Sum256(pt)
				if hex.EncodeToString(h[:]) != c.PlaintextSHA256 {
					t.Fatalf("chunk %d: plaintext hash mismatch", i)
				}
				if _, err := recParseGuac(string(pt)); err != nil {
					t.Fatalf("chunk %d does not hold complete instructions: %v", i, err)
				}
				list.Write(h[:])
				joined = append(joined, pt...)
			}
			if !bytes.Equal(joined, data) {
				t.Fatal("concatenated chunks differ from the recording")
			}
			if hex.EncodeToString(list.Sum(nil)) != v.ChunkListSHA256 {
				t.Fatal("chunk_list_sha256 mismatch")
			}
			// The committed split must be the one the chunking rule produces.
			want := recSplitChunks(ins)
			if len(want) != len(v.Chunks) {
				t.Fatalf("chunking rule gives %d chunks, vectors have %d", len(want), len(v.Chunks))
			}
		})
	}
}
