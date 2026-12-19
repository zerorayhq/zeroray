package operator

import (
	"bytes"
	"encoding/json"
	"math/big"
	"reflect"
	"sort"
	"strings"
)

// wholeMembers are replaced as a whole by a merge patch, so they are
// compared and sent whole: the policy document (ADR-0075) and the marker
// (ADR-0085 decision 8).
var wholeMembers = map[string]bool{"document": true, "managed_by": true}

// toObject converts a Go value to its JSON object form with json.Number
// numbers, the same form as decoded responses.
func toObject(v any) (object, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out object
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if out == nil {
		out = object{}
	}
	return out, nil
}

func toValue(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return v
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out any
	if dec.Decode(&out) != nil {
		return v
	}
	return out
}

// getPath returns the member at a dotted path and whether it is present.
func getPath(o object, path string) (any, bool) {
	parts := strings.Split(path, ".")
	cur := o
	for i, p := range parts {
		v, ok := cur[p]
		if !ok {
			return nil, false
		}
		if i == len(parts)-1 {
			return v, true
		}
		m, ok := v.(object)
		if !ok {
			return nil, false
		}
		cur = m
	}
	return nil, false
}

// setPath sets the member at a dotted path, creating parents.
func setPath(o object, path string, v any) {
	parts := strings.Split(path, ".")
	cur := o
	for _, p := range parts[:len(parts)-1] {
		m, ok := cur[p].(object)
		if !ok {
			m = object{}
			cur[p] = m
		}
		cur = m
	}
	cur[parts[len(parts)-1]] = v
}

// parentPresent reports whether the parent object of a dotted path is in o
// (always true for a top-level member).
func parentPresent(o object, path string) bool {
	i := strings.LastIndex(path, ".")
	if i < 0 {
		return true
	}
	v, ok := getPath(o, path[:i])
	_, isObj := v.(object)
	return ok && isObj
}

// completeDesired fills the members that the spec leaves out: a defaulted
// member gets the API's default and a clearable member gets null, each only
// when its parent object is present (ADR-0085 decision 6). The result is
// the state the operator enforces.
func completeDesired(desired object, defaults map[string]any, clearable []string) {
	keys := make([]string, 0, len(defaults))
	for k := range defaults {
		keys = append(keys, k)
	}
	// Parents before children, so a nested default sees its parent.
	sort.Strings(keys)
	for _, k := range keys {
		if _, ok := getPath(desired, k); !ok && parentPresent(desired, k) {
			setPath(desired, k, toValue(defaults[k]))
		}
	}
	for _, k := range clearable {
		if _, ok := getPath(desired, k); !ok && parentPresent(desired, k) {
			setPath(desired, k, nil)
		}
	}
}

// withoutNulls returns a copy of o without null members, for a create body.
func withoutNulls(o object) object {
	out := object{}
	for k, v := range o {
		switch t := v.(type) {
		case nil:
		case object:
			if wholeMembers[k] {
				out[k] = t
			} else {
				out[k] = withoutNulls(t)
			}
		default:
			out[k] = v
		}
	}
	return out
}

// diff builds the merge patch that turns current into desired for the
// members desired names, and the dotted paths it changes. Members that
// desired does not name (read-only members, members the CRD does not
// expose) are left alone. A null in desired clears a present member.
func diff(desired, current object, prefix string) (object, []string) {
	patch := object{}
	var paths []string
	keys := make([]string, 0, len(desired))
	for k := range desired {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		dv := desired[k]
		cv, present := current[k]
		path := prefix + k
		switch d := dv.(type) {
		case nil:
			if present && cv != nil {
				patch[k] = nil
				paths = append(paths, path)
			}
		case object:
			if wholeMembers[k] {
				if !jsonEqual(d, cv) {
					patch[k] = d
					paths = append(paths, path)
				}
				continue
			}
			c, ok := cv.(object)
			if !ok {
				if n := withoutNulls(d); len(n) > 0 || !present {
					patch[k] = n
					paths = append(paths, path)
				}
				continue
			}
			sub, subPaths := diff(d, c, path+".")
			if len(sub) > 0 {
				patch[k] = sub
				paths = append(paths, subPaths...)
			}
		default:
			if !present || !jsonEqual(dv, cv) {
				patch[k] = dv
				paths = append(paths, path)
			}
		}
	}
	return patch, paths
}

// jsonEqual compares two decoded JSON values; numbers compare by value.
func jsonEqual(a, b any) bool {
	switch x := a.(type) {
	case json.Number:
		y, ok := b.(json.Number)
		if !ok {
			return false
		}
		if x == y {
			return true
		}
		fx, ok1 := new(big.Float).SetString(string(x))
		fy, ok2 := new(big.Float).SetString(string(y))
		return ok1 && ok2 && fx.Cmp(fy) == 0
	case object:
		y, ok := b.(object)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, ok := y[k]
			if !ok || !jsonEqual(v, w) {
				return false
			}
		}
		return true
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !jsonEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	default:
		return reflect.DeepEqual(a, b)
	}
}
