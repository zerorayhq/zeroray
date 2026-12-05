// Package mergepatch applies the members of a JSON merge patch (RFC 7396)
// that the generated Admin API types carry as nullable.Nullable (IF-1,
// issue #190, ADR-0075): an absent member keeps the current value, null
// clears it and a value replaces it.
package mergepatch

import "github.com/oapi-codegen/nullable"

// Ptr applies member m to an optional value stored as a pointer: absent
// keeps *dst, null sets it to nil and a value points it at a copy.
func Ptr[T any](dst **T, m nullable.Nullable[T]) {
	switch {
	case !m.IsSpecified():
	case m.IsNull():
		*dst = nil
	default:
		v := m.MustGet()
		*dst = &v
	}
}

// Value applies member m to an optional value whose zero value means
// unset: absent keeps *dst, null sets the zero value and a value replaces
// it.
func Value[T any](dst *T, m nullable.Nullable[T]) {
	switch {
	case !m.IsSpecified():
	case m.IsNull():
		var zero T
		*dst = zero
	default:
		*dst = m.MustGet()
	}
}

// Get returns the value of member m, or nil when it is absent or null.
func Get[T any](m nullable.Nullable[T]) *T {
	if !m.IsSpecified() || m.IsNull() {
		return nil
	}
	v := m.MustGet()
	return &v
}
