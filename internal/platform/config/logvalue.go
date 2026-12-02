package config

import (
	"log/slog"
	"reflect"
	"strings"
	"time"

	"github.com/zerorayhq/zeroray/internal/platform/logging"
)

// LogValue renders a configuration struct (or pointer to one) for logging
// with its YAML keys as attribute names. Fields tagged `zeroray:"secret"`
// or `zeroray:"env-only"`, and fields whose key is sensitive under
// logging.DefaultRedactKeys, are replaced with logging.Redacted when they are
// set. Configuration types that hold secrets implement slog.LogValuer with
// it, so logging a whole configuration never prints a secret (NFR-SEC-04).
func LogValue(v any) slog.Value {
	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return slog.AnyValue(nil)
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return slog.AnyValue(v)
	}
	return slog.GroupValue(structAttrs(rv)...)
}

func structAttrs(v reflect.Value) []slog.Attr {
	var attrs []slog.Attr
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
		if len(tag) > 1 && tag[1] == "inline" && f.Kind() == reflect.Struct {
			attrs = append(attrs, structAttrs(f)...)
			continue
		}
		if key == "" {
			key = strings.ToLower(sf.Name)
		}
		secret := sf.Tag.Get("zeroray") == "secret" || sf.Tag.Get("zeroray") == "env-only" || logging.IsSensitiveKey(key)
		switch {
		case secret:
			if !f.IsZero() {
				attrs = append(attrs, slog.String(key, logging.Redacted))
			}
		case f.Kind() == reflect.Struct && f.Type() != reflect.TypeFor[time.Duration]():
			attrs = append(attrs, slog.Attr{Key: key, Value: slog.GroupValue(structAttrs(f)...)})
		default:
			attrs = append(attrs, slog.Any(key, f.Interface()))
		}
	}
	return attrs
}
