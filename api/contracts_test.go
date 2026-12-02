package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/pb33f/libopenapi"
	validator "github.com/pb33f/libopenapi-validator"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The tests in this file are the contract linters required by the WS0
// acceptance criteria: every OpenAPI document must be valid OpenAPI 3.1,
// every JSON Schema must be valid draft 2020-12, and every example must
// validate against the schema it belongs to.

const draft2020 = "https://json-schema.org/draft/2020-12/schema"

// filesWithExt returns the files below dir with one of the given extensions,
// sorted. A missing directory yields no files.
func filesWithExt(t *testing.T, dir string, exts ...string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "examples" && path != dir {
			return filepath.SkipDir
		}
		for _, ext := range exts {
			if !d.IsDir() && strings.HasSuffix(path, ext) {
				out = append(out, path)
			}
		}
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("walk %s: %v", dir, err)
	}
	sort.Strings(out)
	return out
}

// validateOpenAPI checks that data is a valid OpenAPI 3.1 document.
func validateOpenAPI(data []byte) error {
	doc, err := libopenapi.NewDocument(data)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	if v := doc.GetVersion(); !strings.HasPrefix(v, "3.1") {
		return fmt.Errorf("openapi version %q, want 3.1.x", v)
	}
	if _, err := doc.BuildV3Model(); err != nil {
		return fmt.Errorf("build model: %w", err)
	}
	v, errs := validator.NewValidator(doc)
	if len(errs) > 0 {
		return fmt.Errorf("create validator: %v", errs)
	}
	if valid, errs := v.ValidateDocument(); !valid {
		var msgs []string
		for _, e := range errs {
			msgs = append(msgs, e.Message+": "+e.Reason)
			for _, se := range e.SchemaValidationErrors {
				msgs = append(msgs, fmt.Sprintf("  line %d: %s: %s", se.Line, se.FieldPath, se.Reason))
			}
		}
		return fmt.Errorf("invalid document:\n%s", strings.Join(msgs, "\n"))
	}
	return nil
}

// compileSchema compiles a JSON Schema file. The compiler validates the
// schema against its meta-schema; the schema must declare draft 2020-12.
func compileSchema(path string) (*jsonschema.Schema, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	m, ok := doc.(map[string]any)
	if !ok || m["$schema"] != draft2020 {
		return nil, fmt.Errorf("$schema must be %q", draft2020)
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := c.AddResource(abs, doc); err != nil {
		return nil, err
	}
	return c.Compile(abs)
}

func validateInstance(s *jsonschema.Schema, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	return s.Validate(inst)
}

func TestOpenAPIDocumentsAreValid31(t *testing.T) {
	for _, path := range filesWithExt(t, "openapi", ".yaml", ".yml", ".json") {
		t.Run(path, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateOpenAPI(data); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		})
	}
}

func TestJSONSchemasAreValid2020(t *testing.T) {
	for _, path := range filesWithExt(t, "schema", ".json") {
		t.Run(path, func(t *testing.T) {
			if _, err := compileSchema(path); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		})
	}
}

// TestJSONSchemaExamplesValidate checks every file in schema/examples/<name>/
// against schema/<name>.json. Files whose name starts with "invalid-" must
// fail validation, so negative examples can document rejected input.
func TestJSONSchemaExamplesValidate(t *testing.T) {
	dirs, err := os.ReadDir(filepath.Join("schema", "examples"))
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		schemaPath := filepath.Join("schema", d.Name()+".json")
		s, err := compileSchema(schemaPath)
		if err != nil {
			t.Errorf("examples/%s has no valid schema %s: %v", d.Name(), schemaPath, err)
			continue
		}
		examples := filesWithExt(t, filepath.Join("schema", "examples", d.Name()), ".json")
		if len(examples) == 0 {
			t.Errorf("schema/examples/%s is empty", d.Name())
		}
		for _, ex := range examples {
			t.Run(ex, func(t *testing.T) {
				err := validateInstance(s, ex)
				if strings.HasPrefix(filepath.Base(ex), "invalid-") {
					if err == nil {
						t.Errorf("%s: negative example validated", ex)
					}
					return
				}
				if err != nil {
					t.Errorf("%s: %v", ex, err)
				}
			})
		}
	}
}

// TestValidatorsRejectBrokenContracts proves the linters above actually
// reject broken input, so an empty api/ directory does not hide a validator
// that accepts everything.
func TestValidatorsRejectBrokenContracts(t *testing.T) {
	cases := []struct {
		file    string
		wantErr bool
		check   func(string) error
	}{
		{"openapi-valid.yaml", false, func(p string) error { b, _ := os.ReadFile(p); return validateOpenAPI(b) }},
		{"openapi-30.yaml", true, func(p string) error { b, _ := os.ReadFile(p); return validateOpenAPI(b) }},
		{"openapi-invalid.yaml", true, func(p string) error { b, _ := os.ReadFile(p); return validateOpenAPI(b) }},
		{"schema-valid.json", false, func(p string) error { _, err := compileSchema(p); return err }},
		{"schema-invalid.json", true, func(p string) error { _, err := compileSchema(p); return err }},
		{"schema-draft07.json", true, func(p string) error { _, err := compileSchema(p); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			err := tc.check(filepath.Join("testdata", "selftest", tc.file))
			if tc.wantErr && err == nil {
				t.Errorf("%s: expected a validation error", tc.file)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("%s: unexpected error: %v", tc.file, err)
			}
		})
	}

	s, err := compileSchema(filepath.Join("testdata", "selftest", "schema-valid.json"))
	if err != nil {
		t.Fatal(err)
	}
	good, _ := json.Marshal(map[string]any{"id": "a", "count": 1})
	bad, _ := json.Marshal(map[string]any{"id": 3})
	for name, body := range map[string][]byte{"good": good, "bad": bad} {
		p := filepath.Join(t.TempDir(), name+".json")
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		err := validateInstance(s, p)
		if (name == "bad") != (err != nil) {
			t.Errorf("instance %s: err=%v", name, err)
		}
	}
}
