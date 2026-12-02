// Package guac encodes and parses Guacamole protocol instructions as IF-7
// (api/spec/remote-channel.md section 2) and IF-10 (api/spec/recording.md
// section 2) define them: elements `<length>.<value>` separated by `,` and
// terminated by `;`, where `<length>` counts Unicode code points.
//
// The package is the shared codec of WS6: the data plane bridge
// (internal/dataplane/remote) and the ray protocol gateway
// (internal/ray/remote) both use it (ADR-0029 decision 3). It has no
// dependencies outside the standard library.
package guac

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Instruction is one parsed instruction. Raw holds the exact encoded bytes
// the instruction was parsed from, so a relay can forward it unchanged.
type Instruction struct {
	Opcode string
	Args   []string
	Raw    []byte
}

// New builds an instruction and its encoding.
func New(opcode string, args ...string) Instruction {
	in := Instruction{Opcode: opcode, Args: args}
	in.Raw = in.Encode()
	return in
}

// Encode returns the wire form of the instruction.
func (in Instruction) Encode() []byte {
	var b strings.Builder
	writeElement(&b, in.Opcode)
	for _, a := range in.Args {
		b.WriteByte(',')
		writeElement(&b, a)
	}
	b.WriteByte(';')
	return []byte(b.String())
}

// String returns the encoding as a string.
func (in Instruction) String() string { return string(in.Encode()) }

// Arg returns argument i or "" when it is missing.
func (in Instruction) Arg(i int) string {
	if i < 0 || i >= len(in.Args) {
		return ""
	}
	return in.Args[i]
}

func writeElement(b *strings.Builder, v string) {
	b.WriteString(strconv.Itoa(utf8.RuneCountInString(v)))
	b.WriteByte('.')
	b.WriteString(v)
}

// Errors returned by the parsers.
var (
	// ErrSyntax is a malformed instruction.
	ErrSyntax = errors.New("guac: malformed instruction")
	// ErrTooLarge is an instruction above the configured limit.
	ErrTooLarge = errors.New("guac: instruction too large")
)

// maxLengthDigits bounds the decimal length prefix; 9 digits are far above
// any limit used in ZeroRay.
const maxLengthDigits = 9

// Reader parses instructions from a byte stream in which instructions may be
// split at any byte, including inside a UTF-8 sequence (the IF-3 stream).
type Reader struct {
	r   *bufio.Reader
	max int
	buf []byte
}

// NewReader returns a Reader. max bounds the encoded size of one instruction
// in bytes; 0 means no bound.
func NewReader(r io.Reader, max int) *Reader {
	return &Reader{r: bufio.NewReaderSize(r, 64<<10), max: max}
}

// SetLimit changes the per-instruction size bound; 0 means no bound.
func (p *Reader) SetLimit(max int) { p.max = max }

// Buffered returns the number of bytes that can be read without blocking.
func (p *Reader) Buffered() int { return p.r.Buffered() }

// Read returns the next instruction. At a clean end of input it returns
// io.EOF; an end inside an instruction returns io.ErrUnexpectedEOF.
func (p *Reader) Read() (Instruction, error) {
	p.buf = p.buf[:0]
	var elems []string
	for {
		n, err := p.readLength(len(elems) == 0 && len(p.buf) == 0)
		if err != nil {
			return Instruction{}, err
		}
		start := len(p.buf)
		if err := p.readCodePoints(n); err != nil {
			return Instruction{}, err
		}
		elems = append(elems, string(p.buf[start:]))
		term, err := p.r.ReadByte()
		if err != nil {
			return Instruction{}, unexpected(err)
		}
		if err := p.push(term); err != nil {
			return Instruction{}, err
		}
		switch term {
		case ',':
			continue
		case ';':
			raw := make([]byte, len(p.buf))
			copy(raw, p.buf)
			return Instruction{Opcode: elems[0], Args: elems[1:], Raw: raw}, nil
		default:
			return Instruction{}, ErrSyntax
		}
	}
}

func (p *Reader) push(b ...byte) error {
	p.buf = append(p.buf, b...)
	if p.max > 0 && len(p.buf) > p.max {
		return ErrTooLarge
	}
	return nil
}

// readLength reads `<digits>.`; atStart says that a clean EOF is allowed.
func (p *Reader) readLength(atStart bool) (int, error) {
	n, digits := 0, 0
	for {
		c, err := p.r.ReadByte()
		if err != nil {
			if atStart && digits == 0 && errors.Is(err, io.EOF) {
				return 0, io.EOF
			}
			return 0, unexpected(err)
		}
		if err := p.push(c); err != nil {
			return 0, err
		}
		switch {
		case c >= '0' && c <= '9':
			if digits == 1 && n == 0 {
				return 0, ErrSyntax // canonical lengths only: no leading zero
			}
			digits++
			if digits > maxLengthDigits {
				return 0, ErrSyntax
			}
			n = n*10 + int(c-'0')
		case c == '.' && digits > 0:
			return n, nil
		default:
			return 0, ErrSyntax
		}
	}
}

// readCodePoints reads n complete UTF-8 code points.
func (p *Reader) readCodePoints(n int) error {
	for i := 0; i < n; i++ {
		c, err := p.r.ReadByte()
		if err != nil {
			return unexpected(err)
		}
		if err := p.push(c); err != nil {
			return err
		}
		if c < utf8.RuneSelf {
			continue
		}
		size := utf8Len(c)
		if size == 0 {
			return ErrSyntax
		}
		for j := 1; j < size; j++ {
			cc, err := p.r.ReadByte()
			if err != nil {
				return unexpected(err)
			}
			if cc&0xC0 != 0x80 {
				return ErrSyntax
			}
			if err := p.push(cc); err != nil {
				return err
			}
		}
		if r, _ := utf8.DecodeRune(p.buf[len(p.buf)-size:]); r == utf8.RuneError {
			return ErrSyntax
		}
	}
	return nil
}

func utf8Len(c byte) int {
	switch {
	case c&0xE0 == 0xC0:
		return 2
	case c&0xF0 == 0xE0:
		return 3
	case c&0xF8 == 0xF0:
		return 4
	}
	return 0
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// ParseMessage parses a WebSocket text message that must contain one or
// more complete instructions (IF-7 section 2). maxInstruction bounds every
// instruction's encoded size in bytes; 0 means no bound.
func ParseMessage(msg []byte, maxInstruction int) ([]Instruction, error) {
	if !utf8.Valid(msg) {
		return nil, ErrSyntax
	}
	var out []Instruction
	rest := msg
	for len(rest) > 0 {
		in, n, err := parseOne(rest, maxInstruction)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
		rest = rest[n:]
	}
	if len(out) == 0 {
		return nil, ErrSyntax
	}
	return out, nil
}

// parseOne parses the instruction at the start of b (valid UTF-8) and
// returns it with its encoded length.
func parseOne(b []byte, max int) (Instruction, int, error) {
	var elems []string
	i := 0
	for {
		if max > 0 && i > max {
			return Instruction{}, 0, ErrTooLarge
		}
		n, digits := 0, 0
		for i < len(b) && b[i] >= '0' && b[i] <= '9' {
			if digits == 1 && n == 0 {
				return Instruction{}, 0, ErrSyntax // no leading zero
			}
			digits++
			if digits > maxLengthDigits {
				return Instruction{}, 0, ErrSyntax
			}
			n = n*10 + int(b[i]-'0')
			i++
		}
		if digits == 0 || i >= len(b) || b[i] != '.' {
			return Instruction{}, 0, ErrSyntax
		}
		i++
		start := i
		for k := 0; k < n; k++ {
			if i >= len(b) {
				return Instruction{}, 0, ErrSyntax
			}
			_, size := utf8.DecodeRune(b[i:])
			i += size
		}
		elems = append(elems, string(b[start:i]))
		if i >= len(b) {
			return Instruction{}, 0, ErrSyntax
		}
		term := b[i]
		i++
		if max > 0 && i > max {
			return Instruction{}, 0, ErrTooLarge
		}
		switch term {
		case ',':
			continue
		case ';':
			raw := make([]byte, i)
			copy(raw, b[:i])
			return Instruction{Opcode: elems[0], Args: elems[1:], Raw: raw}, i, nil
		default:
			return Instruction{}, 0, ErrSyntax
		}
	}
}

// Writer writes instructions to a byte stream.
type Writer struct{ w io.Writer }

// NewWriter returns a Writer.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write writes the raw form of each instruction (or its encoding when Raw is
// empty) in one write call.
func (w *Writer) Write(ins ...Instruction) error {
	var buf []byte
	for _, in := range ins {
		if len(in.Raw) > 0 {
			buf = append(buf, in.Raw...)
		} else {
			buf = append(buf, in.Encode()...)
		}
	}
	if _, err := w.w.Write(buf); err != nil {
		return fmt.Errorf("guac: write: %w", err)
	}
	return nil
}

// Handshake size bounds of IF-7 section 3 step 2.
const (
	MinSize = 64
	MaxSize = 8192
	MinDPI  = 48
	MaxDPI  = 480
)

// ValidHandshakeSize checks the initial `size,<width>,<height>,<dpi>`
// instruction against the bounds of IF-7 section 3 step 2.
func ValidHandshakeSize(in Instruction) bool {
	return in.Opcode == "size" && len(in.Args) == 3 &&
		InRange(in.Args[0], MinSize, MaxSize) && InRange(in.Args[1], MinSize, MaxSize) && InRange(in.Args[2], MinDPI, MaxDPI)
}

// InRange reports whether s is a canonical decimal integer in [lo, hi].
func InRange(s string, lo, hi int) bool {
	if s == "" || len(s) > 9 || (len(s) > 1 && s[0] == '0') {
		return false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n >= lo && n <= hi
}
