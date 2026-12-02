package edgeapi

import (
	"encoding/json"
	"fmt"
	"slices"
)

// reportedAudit is the part of an IF-8 event that the control plane checks
// on events reported over the edge link.
type reportedAudit struct {
	ID        string          `json:"id"`
	Time      string          `json:"time"`
	Class     string          `json:"class"`
	Action    string          `json:"action"`
	Outcome   string          `json:"outcome"`
	Component string          `json:"component"`
	Details   json.RawMessage `json:"details"`
	Actor     *struct {
		Type string `json:"type"`
	} `json:"actor"`
}

// validateReportedAudit checks an audit event reported over the edge link.
// Data planes and rays are untrusted (section 8.1): the event must be
// a JSON object with the reported event ID, the IF-8 core members, a
// component that is the data plane or a ray (a ray when
// relayed), and must claim neither the admin class nor an admin, API token
// or control plane actor, which only the control plane writes.
//
// Full validation against api/schema/audit-event.json is not applied
// because the IF-2 telemetry example itself does not conform to IF-8 (no
// actor, time without milliseconds); this is raised on issue #30.
func validateReportedAudit(eventID string, raw []byte, relayed bool) error {
	var ev reportedAudit
	if err := json.Unmarshal(raw, &ev); err != nil {
		return fmt.Errorf("audit event %s is not an IF-8 JSON object", eventID)
	}
	switch {
	case ev.ID != eventID:
		return fmt.Errorf("audit event %s carries id %q", eventID, ev.ID)
	case ev.Time == "" || ev.Action == "" || ev.Outcome == "":
		return fmt.Errorf("audit event %s lacks time, action or outcome", eventID)
	case len(ev.Details) == 0 || ev.Details[0] != '{':
		return fmt.Errorf("audit event %s lacks details", eventID)
	case !slices.Contains([]string{"access", "auth", "system"}, ev.Class):
		return fmt.Errorf("audit event %s claims class %q", eventID, ev.Class)
	case ev.Component != "dataplane" && ev.Component != "ray":
		return fmt.Errorf("audit event %s claims component %q", eventID, ev.Component)
	case relayed && ev.Component != "ray":
		return fmt.Errorf("relayed audit event %s claims component %q", eventID, ev.Component)
	case ev.Actor != nil && slices.Contains([]string{"admin", "api_token", "controlplane"}, ev.Actor.Type):
		return fmt.Errorf("audit event %s claims actor type %q", eventID, ev.Actor.Type)
	}
	return nil
}
