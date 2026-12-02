// Package config loads typed, validated configuration for the ZeroRay
// binaries from an optional YAML file and environment variables (ADR-0006).
//
// Precedence, lowest first: the defaults already set in the destination
// struct, the YAML file, environment variables. The environment variable for a
// field is the prefix followed by the upper-cased YAML key path joined with
// underscores, for example ZERORAY_SERVER_LISTEN_ADDR for server.listen_addr.
// Appending _FILE to that name reads the value from a file instead, which is
// how Kubernetes secrets are mounted; the value is trimmed of surrounding
// whitespace. Unknown YAML keys are an error, so a typo does not silently fall
// back to a default.
//
// A field tagged `zeroray:"env-only"` is a secret that must not be written
// into a configuration file: Load rejects a file that sets it, so the value
// can only come from the environment variable or its _FILE form (for example
// the PKCS#11 PIN from a mounted Kubernetes secret).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Validator is implemented by configuration structs. Validate is called after
// the file and environment have been applied.
type Validator interface {
	Validate() error
}

// Load fills dst (a pointer to a struct) from path, if path is not empty, and
// from environment variables named with prefix, then calls dst.Validate.
// lookupEnv is normally os.LookupEnv; tests pass their own.
func Load(path, prefix string, lookupEnv func(string) (string, bool), dst Validator) error {
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.Elem().Kind() != reflect.Struct {
		return errors.New("config: destination must be a pointer to a struct")
	}
	if path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- the path is operator-supplied configuration.
		if err != nil {
			return fmt.Errorf("config: read %s: %w", path, err)
		}
		before := envOnlyValues(rv.Elem(), strings.ToUpper(prefix))
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("config: parse %s: %w", path, err)
		}
		for name, v := range envOnlyValues(rv.Elem(), strings.ToUpper(prefix)) {
			if !reflect.DeepEqual(before[name], v) {
				return fmt.Errorf("config: %s sets a secret that is only accepted from %s or %s_FILE", path, name, name)
			}
		}
	}
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	if err := applyEnv(rv.Elem(), strings.ToUpper(prefix), lookupEnv); err != nil {
		return err
	}
	if err := dst.Validate(); err != nil {
		return fmt.Errorf("config: invalid: %w", err)
	}
	return nil
}

// EnvNames returns every environment variable name Load would consult for
// dst, in field order. It is used to document the configuration surface.
func EnvNames(prefix string, dst any) []string {
	var names []string
	_ = walk(reflect.ValueOf(dst).Elem(), strings.ToUpper(prefix), func(name string, _ reflect.Value) error {
		names = append(names, name)
		return nil
	})
	return names
}

func applyEnv(v reflect.Value, prefix string, lookupEnv func(string) (string, bool)) error {
	return walk(v, prefix, func(name string, f reflect.Value) error {
		val, ok := lookupEnv(name)
		if fileName, fok := lookupEnv(name + "_FILE"); fok && fileName != "" {
			if ok {
				return fmt.Errorf("config: both %s and %s_FILE are set", name, name)
			}
			raw, err := os.ReadFile(fileName) // #nosec G304 -- the path is operator-supplied configuration.
			if err != nil {
				return fmt.Errorf("config: %s_FILE: %w", name, err)
			}
			val, ok = strings.TrimSpace(string(raw)), true
		}
		if !ok {
			return nil
		}
		if err := setFromString(f, val); err != nil {
			return fmt.Errorf("config: %s: %w", name, err)
		}
		return nil
	})
}

// envOnlyValues returns the current values of the fields tagged
// `zeroray:"env-only"`, keyed by environment variable name.
func envOnlyValues(v reflect.Value, prefix string) map[string]any {
	out := map[string]any{}
	_ = walkTagged(v, prefix, func(name string, f reflect.Value, sf reflect.StructField) error {
		if sf.Tag.Get("zeroray") == "env-only" {
			out[name] = f.Interface()
		}
		return nil
	})
	return out
}

// walk calls fn for every settable leaf field, with its environment name.
func walk(v reflect.Value, prefix string, fn func(string, reflect.Value) error) error {
	return walkTagged(v, prefix, func(name string, f reflect.Value, _ reflect.StructField) error {
		return fn(name, f)
	})
}

// walkTagged is walk that also passes the struct field.
func walkTagged(v reflect.Value, prefix string, fn func(string, reflect.Value, reflect.StructField) error) error {
	t := v.Type()
	for i := range t.NumField() {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		tag := strings.Split(sf.Tag.Get("yaml"), ",")
		key := tag[0]
		if key == "-" {
			continue
		}
		f := v.Field(i)
		if slices.Contains(tag[1:], "inline") && f.Kind() == reflect.Struct {
			if err := walkTagged(f, prefix, fn); err != nil {
				return err
			}
			continue
		}
		if key == "" {
			key = strings.ToLower(sf.Name)
		}
		name := prefix + "_" + strings.ToUpper(key)
		if f.Kind() == reflect.Struct && f.Type() != reflect.TypeFor[time.Duration]() {
			if err := walkTagged(f, name, fn); err != nil {
				return err
			}
			continue
		}
		if err := fn(name, f, sf); err != nil {
			return err
		}
	}
	return nil
}

func setFromString(f reflect.Value, s string) error {
	if f.Type() == reflect.TypeFor[time.Duration]() {
		d, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		f.SetInt(int64(d))
		return nil
	}
	switch f.Kind() {
	case reflect.String:
		f.SetString(s)
	case reflect.Bool:
		b, err := strconv.ParseBool(s)
		if err != nil {
			return err
		}
		f.SetBool(b)
	case reflect.Int, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(s, 10, f.Type().Bits())
		if err != nil {
			return err
		}
		f.SetInt(n)
	case reflect.Uint, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(s, 10, f.Type().Bits())
		if err != nil {
			return err
		}
		f.SetUint(n)
	case reflect.Slice:
		if f.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("unsupported slice type %s", f.Type())
		}
		var items []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				items = append(items, p)
			}
		}
		f.Set(reflect.ValueOf(items))
	default:
		return fmt.Errorf("unsupported field type %s", f.Type())
	}
	return nil
}
