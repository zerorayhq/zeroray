package audit

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/zerorayhq/zeroray/api"
)

const schemaFile = "schema/audit-event.json"

var (
	schemaOnce sync.Once
	schema     *jsonschema.Schema
	schemaErr  error
)

// eventSchema compiles api/schema/audit-event.json (IF-8) once, with format
// assertions on, the same way api/contracts_test.go checks the examples.
func eventSchema() (*jsonschema.Schema, error) {
	schemaOnce.Do(func() {
		data, err := api.Schemas.ReadFile(schemaFile)
		if err != nil {
			schemaErr = err
			return
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			schemaErr = fmt.Errorf("parse %s: %w", schemaFile, err)
			return
		}
		c := jsonschema.NewCompiler()
		c.DefaultDraft(jsonschema.Draft2020)
		c.AssertFormat()
		const url = "https://zeroray.dev/schema/audit-event.json"
		if err := c.AddResource(url, doc); err != nil {
			schemaErr = err
			return
		}
		schema, schemaErr = c.Compile(url)
	})
	return schema, schemaErr
}

// ValidationError lists why an event does not conform to IF-8. Violations
// name JSON Pointers into the event and the failed schema keyword, never
// the offending values, so logging them cannot leak an unredacted secret.
type ValidationError struct {
	Violations []string
}

func (e *ValidationError) Error() string {
	return "audit event does not conform to IF-8: " + strings.Join(e.Violations, "; ")
}

func invalid(format string, args ...any) *ValidationError {
	return &ValidationError{Violations: []string{fmt.Sprintf(format, args...)}}
}

// parseEmitted parses and validates an event as an emitter sends it:
// IF-8 JSON without prev_hash and hash (FR-AUD-01). It returns the decoded
// event, ready for chaining.
func parseEmitted(data []byte) (map[string]any, error) {
	ev, err := decodeObject(data)
	if err != nil {
		return nil, invalid("not a JSON object: %v", err)
	}
	for _, k := range []string{"prev_hash", "hash"} {
		if _, ok := ev[k]; ok {
			return nil, invalid("/%s: set by the audit store, not by the emitter", k)
		}
	}
	if err := validateEvent(ev); err != nil {
		return nil, err
	}
	// The schema allows integers up to ±(2^53-1) only; checking the
	// canonical form here also refuses forms it cannot write.
	if _, err := canonicalJSON(ev); err != nil {
		return nil, invalid("%v", err)
	}
	// Everything the insert converts must be checked here, so that an
	// event that conforms to the schema but cannot be stored becomes a
	// rejection and never fails the whole batch (ADR-0020 item 4).
	if _, err := time.Parse(time.RFC3339Nano, ev["time"].(string)); err != nil {
		return nil, invalid("/time: not a representable time")
	}
	if ptr := findNUL(ev, ""); ptr != "" {
		return nil, invalid("%s: contains U+0000, which PostgreSQL text cannot store", ptr)
	}
	return ev, nil
}

// findNUL returns the JSON Pointer of the first member name or string that
// contains U+0000, or "".
func findNUL(v any, ptr string) string {
	switch x := v.(type) {
	case string:
		if strings.ContainsRune(x, 0) {
			return ptr
		}
	case []any:
		for i, e := range x {
			if p := findNUL(e, ptr+"/"+strconv.Itoa(i)); p != "" {
				return p
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			name := truncate(strings.ReplaceAll(k, "\x00", "\\u0000"), 64)
			if strings.ContainsRune(k, 0) {
				return ptr + "/" + name
			}
			if p := findNUL(x[k], ptr+"/"+name); p != "" {
				return p
			}
		}
	}
	return ""
}

// validateEvent validates a decoded event against the IF-8 schema.
func validateEvent(ev map[string]any) error {
	s, err := eventSchema()
	if err != nil {
		return fmt.Errorf("audit: IF-8 schema: %w", err)
	}
	err = s.Validate(ev)
	if err == nil {
		return nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return invalid("%v", err)
	}
	return &ValidationError{Violations: violations(ve)}
}

// violations flattens a validation error tree into "pointer: keyword"
// entries for the leaves.
func violations(ve *jsonschema.ValidationError) []string {
	var out []string
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			parts := make([]string, len(e.InstanceLocation))
			for i, p := range e.InstanceLocation {
				parts[i] = truncate(p, 64)
			}
			ptr := "/" + strings.Join(parts, "/")
			kw := "schema"
			if e.ErrorKind != nil {
				if p := e.ErrorKind.KeywordPath(); len(p) > 0 {
					kw = strings.Join(p, "/")
				}
			}
			if ap, ok := e.ErrorKind.(*kind.AdditionalProperties); ok {
				// Member names are schema vocabulary, not values.
				for _, p := range ap.Properties {
					out = append(out, strings.TrimSuffix(ptr, "/")+"/"+truncate(p, 64)+": not allowed")
				}
				return
			}
			out = append(out, ptr+": "+kw)
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	slices.Sort(out)
	return slices.Compact(out)
}

// truncate shortens emitter-controlled text before it is logged.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
