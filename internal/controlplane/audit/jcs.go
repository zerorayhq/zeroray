package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// ZeroHash is prev_hash of the first event of the chain
// (api/spec/audit-cef-mapping.md section 2).
const ZeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Limits on an emitted event, checked before it is parsed further.
const (
	// MaxEventSize is the largest event JSON the store accepts, in bytes.
	MaxEventSize = 1 << 20
	// MaxDepth is the deepest nesting of objects and arrays accepted.
	MaxDepth = 32
)

// maxSafeInteger is the largest integer the IF-8 schema allows in details
// (2^53 - 1), so every number has one exact decimal form.
const maxSafeInteger = 1<<53 - 1

// decodeObject parses one JSON object into map[string]any with json.Number
// numbers. Unlike encoding/json it refuses duplicate member names and
// trailing data: two parsers that disagree on which duplicate wins would see
// different events behind the same hash.
func decodeObject(data []byte) (map[string]any, error) {
	if len(data) > MaxEventSize {
		return nil, fmt.Errorf("event larger than %d bytes", MaxEventSize)
	}
	// encoding/json silently replaces invalid UTF-8 and lone surrogate
	// escapes with U+FFFD; RFC 8785 (I-JSON) requires refusing them, so the
	// stored event never differs from what the emitter sent.
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8")
	}
	if err := checkSurrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON object")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("event is not a JSON object")
	}
	return m, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, fmt.Errorf("nested deeper than %d levels", MaxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			m := map[string]any{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, errors.New("object member name is not a string")
				}
				if _, dup := m[k]; dup {
					return nil, fmt.Errorf("duplicate member %q", k)
				}
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return m, nil
		case '[':
			a := []any{}
			for dec.More() {
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return a, nil
		}
		return nil, fmt.Errorf("unexpected delimiter %v", t)
	default:
		return t, nil
	}
}

// canonicalJSON returns the RFC 8785 (JCS) form of a value decoded by
// decodeObject. Numbers must be integers within ±(2^53 - 1), as the IF-8
// schema requires, so they are written as plain decimal integers.
func canonicalJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := writeCanonical(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writeCanonical(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case json.Number:
		i, err := exactInteger(x)
		if err != nil {
			return err
		}
		b.WriteString(strconv.FormatInt(i, 10))
	case string:
		writeCanonicalString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonicalString(b, k)
			b.WriteByte(':')
			if err := writeCanonical(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value of type %T", v)
	}
	return nil
}

// exactInteger accepts 12, -3, 1.0 and 1e2, and refuses fractions and
// integers outside ±(2^53 - 1).
func exactInteger(n json.Number) (int64, error) {
	if i, err := strconv.ParseInt(n.String(), 10, 64); err == nil {
		if i > maxSafeInteger || i < -maxSafeInteger {
			return 0, fmt.Errorf("integer %s out of range", n)
		}
		return i, nil
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil || math.Trunc(f) != f || math.Abs(f) > maxSafeInteger {
		return 0, fmt.Errorf("number %s is not an integer within ±(2^53-1)", n)
	}
	return int64(f), nil
}

// compareUTF16 orders member names by their UTF-16 code units (RFC 8785
// section 3.2.3).
func compareUTF16(a, b string) int {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	return slices.Compare(ua, ub)
}

// writeCanonicalString escapes like ECMAScript JSON.stringify: only '"',
// '\' and control characters; everything else is written as UTF-8.
func writeCanonicalString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// chainHash computes hash(event) = lowercase hex SHA-256 of the canonical
// JSON of the event without its "hash" member, which must already carry
// prev_hash (api/spec/audit-cef-mapping.md section 2).
func chainHash(ev map[string]any) (string, error) {
	c := make(map[string]any, len(ev))
	for k, v := range ev {
		if k != "hash" {
			c[k] = v
		}
	}
	b, err := canonicalJSON(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// checkSurrogates refuses \u escapes that encode a lone UTF-16 surrogate.
// A backslash occurs only inside strings in valid JSON, so scanning every
// escape of the raw input is enough.
func checkSurrogates(data []byte) error {
	hex4 := func(i int) (rune, bool) {
		if i+6 > len(data) || data[i] != '\\' || data[i+1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
		return rune(v), err == nil
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		r, ok := hex4(i)
		if !ok {
			i++ // skip the escaped character, which may be a backslash
			continue
		}
		switch {
		case r >= 0xD800 && r <= 0xDBFF:
			lo, ok := hex4(i + 6)
			if !ok || lo < 0xDC00 || lo > 0xDFFF {
				return errors.New("lone UTF-16 surrogate escape")
			}
			i += 11
		case r >= 0xDC00 && r <= 0xDFFF:
			return errors.New("lone UTF-16 surrogate escape")
		default:
			i += 5
		}
	}
	return nil
}

// DecodeEvent decodes stored event JSON as the store does: numbers stay
// exact (json.Number), duplicate member names and lone surrogates are
// refused. The SIEM exporter reads stored events with it.
func DecodeEvent(data []byte) (map[string]any, error) { return decodeObject(data) }

// CanonicalJSON returns the RFC 8785 form of a value returned by
// DecodeEvent or of any part of it.
func CanonicalJSON(v any) ([]byte, error) { return canonicalJSON(v) }
