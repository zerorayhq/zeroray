package siem

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zerorayhq/zeroray/internal/controlplane/audit"
)

// Limits of api/spec/audit-cef-mapping.md sections 4.1 and 5.
const (
	cefMsgMax       = 1023
	kvDetailsMax    = 8192
	truncMarker     = "...[truncated]"
	defaultFacility = 13 // log audit
)

type eventName struct {
	name             string
	success, failure int
}

// names is the table of api/spec/audit-cef-mapping.md section 4; tests
// fail when it differs from that table or from the IF-8 schema.
var names = map[string]eventName{
	"access.allow":               {"Access allowed", 3, 3},
	"access.deny":                {"Access denied", 5, 5},
	"access.session_start":       {"Application session started", 3, 5},
	"access.session_end":         {"Application session ended", 3, 5},
	"access.revoke":              {"Access revoked", 5, 5},
	"access.recording_start":     {"Session recording started", 3, 7},
	"access.recording_end":       {"Session recording ended", 3, 7},
	"access.request_create":      {"Access requested", 3, 3},
	"access.request_approve":     {"Access request approved", 5, 5},
	"access.request_reject":      {"Access request rejected", 3, 3},
	"access.request_cancel":      {"Access request cancelled", 2, 2},
	"access.request_expire":      {"Access request expired", 3, 3},
	"access.grant_revoke":        {"Temporary access revoked", 5, 5},
	"access.grant_expire":        {"Temporary access expired", 3, 3},
	"access.grant_use":           {"Temporary access used", 4, 4},
	"auth.login":                 {"User login", 3, 5},
	"auth.logout":                {"User logout", 3, 3},
	"auth.refresh":               {"Session refreshed", 2, 5},
	"auth.expire":                {"Session expired", 3, 3},
	"auth.terminate":             {"Session terminated", 5, 5},
	"auth.lockout":               {"Login locked out", 7, 7},
	"admin.create":               {"Configuration object created", 4, 6},
	"admin.update":               {"Configuration object changed", 4, 6},
	"admin.delete":               {"Configuration object deleted", 5, 6},
	"admin.invoke":               {"Administrative action", 4, 6},
	"admin.replay":               {"Recording replayed", 5, 6},
	"admin.export":               {"Recording exported", 6, 6},
	"system.ray_enroll":          {"Ray enrolled", 4, 7},
	"system.dataplane_join":      {"Data plane joined", 4, 7},
	"system.certificate_issue":   {"Certificate issued", 3, 7},
	"system.certificate_renew":   {"Certificate renewed", 3, 7},
	"system.certificate_failure": {"Certificate operation failed", 7, 7},
	"system.key_rotate":          {"Signing key rotated", 4, 8},
	"system.component_state":     {"Component state changed", 3, 7},
	"system.checkpoint":          {"Audit checkpoint written", 3, 8},
	"system.prune":               {"Audit events pruned", 4, 8},
	"system.recording_delete":    {"Recording deleted by retention", 4, 7},
	"system.chain_verify":        {"Audit chain verified", 3, 10},
	"system.siem_delivery":       {"SIEM delivery state", 3, 7},
	"system.host_key_pin":        {"SSH host key pinned on first use", 4, 7},
	"system.host_key_mismatch":   {"SSH host key mismatch", 8, 8},
	"system.lockout":             {"Enrollment locked out", 7, 7},
}

// fallbackName is used for an action the table does not list yet, so an
// emitter added before this table never stalls a destination (ADR-0037
// item 13): the signature becomes the name, with severity 5 for success
// and 7 for failure.
var fallbackName = eventName{"", 5, 7}

var (
	cefHeaderEsc = strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\r", " ", "\n", " ")
	cefValueEsc  = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\r", `\r`, "\n", `\n`)
	kvValueEsc   = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", `\r`, "\n", `\n`, "\t", `\t`)
)

// str reads a string member along path.
func str(ev map[string]any, path ...string) (string, bool) {
	var cur any = ev
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		if cur, ok = m[p]; !ok {
			return "", false
		}
	}
	s, ok := cur.(string)
	return s, ok
}

// truncate cuts s to max code points including the marker.
func truncate(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxRunes-len(truncMarker)]) + truncMarker
}

// severity returns the CEF name and severity of a stored event.
func severity(ev map[string]any) (string, string, int, error) {
	class, _ := str(ev, "class")
	action, _ := str(ev, "action")
	outcome, _ := str(ev, "outcome")
	sig := class + "." + action
	if class == "" || action == "" {
		return "", "", 0, fmt.Errorf("siem: event without class or action")
	}
	n, ok := names[sig]
	if !ok {
		n = fallbackName
		n.name = sig
	}
	sev := n.success
	if outcome == audit.OutcomeFailure {
		sev = n.failure
	}
	return sig, n.name, sev, nil
}

// FormatCEF renders a stored event as the CEF line of
// api/spec/audit-cef-mapping.md section 4 (FR-AUD-04).
func FormatCEF(ev map[string]any, version string) (string, error) {
	sig, name, sev, err := severity(ev)
	if err != nil {
		return "", err
	}
	ts, _ := str(ev, "time")
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return "", fmt.Errorf("siem: time: %w", err)
	}
	details, err := audit.CanonicalJSON(ev["details"])
	if err != nil {
		return "", fmt.Errorf("siem: details: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CEF:0|ZeroRay|ZeroRay|%s|%s|%s|%d|",
		cefHeaderEsc.Replace(version), cefHeaderEsc.Replace(sig), cefHeaderEsc.Replace(name), sev)
	first := true
	add := func(k, v string) {
		if !first {
			b.WriteByte(' ')
		}
		first = false
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(cefValueEsc.Replace(v))
	}
	opt := func(k string, path ...string) {
		if v, ok := str(ev, path...); ok {
			add(k, v)
		}
	}
	labeled := func(k, label string, path ...string) {
		if v, ok := str(ev, path...); ok {
			add(k, v)
			add(k+"Label", label)
		}
	}
	add("rt", strconv.FormatInt(t.UnixMilli(), 10))
	opt("externalId", "id")
	opt("cat", "class")
	opt("act", "action")
	opt("outcome", "outcome")
	opt("deviceProcessName", "component")
	opt("suid", "actor", "id")
	opt("suser", "actor", "name")
	opt("src", "source", "ip")
	opt("requestClientApplication", "source", "user_agent")
	switch tt, _ := str(ev, "target", "type"); tt {
	case "application":
		opt("dhost", "target", "name")
	case "user":
		opt("duser", "target", "name")
	}
	labeled("cs1", "sessionId", "session_id")
	labeled("cs2", "requestId", "request_id")
	labeled("cs3", "actorType", "actor", "type")
	labeled("cs4", "identityProvider", "actor", "idp")
	labeled("cs5", "targetType", "target", "type")
	labeled("cs6", "targetId", "target", "id")
	labeled("flexString1", "eventHash", "hash")
	labeled("flexString2", "sourceCountry", "source", "country")
	add("msg", truncate(string(details), cefMsgMax))
	return b.String(), nil
}

var kvFields = [][]string{
	{"id"}, {"time"}, {"class"}, {"action"}, {"outcome"},
	{"actor", "type"}, {"actor", "id"}, {"actor", "name"}, {"actor", "idp"},
	{"source", "ip"}, {"source", "country"}, {"source", "user_agent"},
	{"target", "type"}, {"target", "id"}, {"target", "name"},
	{"session_id"}, {"request_id"}, {"component"},
}

// FormatKV renders a stored event as the structured key-value line of
// api/spec/audit-cef-mapping.md section 5 (FR-AUD-04).
func FormatKV(ev map[string]any) (string, error) {
	details, err := audit.CanonicalJSON(ev["details"])
	if err != nil {
		return "", fmt.Errorf("siem: details: %w", err)
	}
	var b strings.Builder
	kv := func(k, v string) {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k)
		b.WriteString(`="`)
		b.WriteString(kvValueEsc.Replace(v))
		b.WriteByte('"')
	}
	for _, f := range kvFields {
		if v, ok := str(ev, f...); ok {
			kv(strings.Join(f, "."), v)
		}
	}
	kv("details", truncate(string(details), kvDetailsMax))
	for _, k := range []string{"prev_hash", "hash"} {
		if v, ok := str(ev, k); ok {
			kv(k, v)
		}
	}
	return b.String(), nil
}

// syslogSeverity maps a CEF severity to an RFC 5424 severity (section 3).
func syslogSeverity(cef int) int {
	switch {
	case cef <= 3:
		return 6
	case cef <= 6:
		return 5
	case cef <= 8:
		return 4
	default:
		return 2
	}
}

// Message renders one RFC 5424 syslog message (without transport framing)
// for a stored event in the destination's format (section 3).
func Message(ev map[string]any, format, hostname, version string, facility int) ([]byte, error) {
	sig, _, sev, err := severity(ev)
	if err != nil {
		return nil, err
	}
	var msg string
	switch format {
	case "cef":
		msg, err = FormatCEF(ev, version)
	case "kv":
		msg, err = FormatKV(ev)
	default:
		return nil, fmt.Errorf("siem: unknown format %q", format)
	}
	if err != nil {
		return nil, err
	}
	ts, _ := str(ev, "time")
	if hostname == "" {
		hostname = "-"
	}
	pri := facility*8 + syslogSeverity(sev)
	return fmt.Appendf(nil, "<%d>1 %s %s zeroray - %s - %s", pri, ts, hostname, sig, msg), nil
}
