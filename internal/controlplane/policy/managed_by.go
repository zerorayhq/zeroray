package policy

import (
	"github.com/oapi-codegen/nullable"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
)

// The ownership marker managed_by of policies (contract change #311,
// ADR-0085 decision 8, FR-ADM-03). The Admin API stores, returns, filters
// and audits it and does not restrict writes to a managed policy. Request
// validation against admin.yaml has already refused a marker without tool
// or with an empty id (422).

func managedByToAPI(m *ManagedBy) *adminapi.ManagedBy {
	if m == nil {
		return nil
	}
	out := &adminapi.ManagedBy{Tool: m.Tool}
	if m.ID != nil {
		out.Id = ptr(*m.ID)
	}
	return out
}

func managedByFromAPI(m *adminapi.ManagedBy) *ManagedBy {
	if m == nil {
		return nil
	}
	out := &ManagedBy{Tool: m.Tool}
	if m.Id != nil {
		out.ID = ptr(*m.Id)
	}
	return out
}

// patchManagedBy applies the managed_by member of a merge patch: absent
// keeps the marker, null clears it, and an object replaces it as a whole,
// so an id the object leaves out is cleared (the exception to ADR-0075
// decision 3 that ADR-0085 decision 8 makes: a marker is one claim).
func patchManagedBy(dst **ManagedBy, p nullable.Nullable[adminapi.ManagedBy]) {
	switch {
	case !p.IsSpecified():
	case p.IsNull():
		*dst = nil
	default:
		m := p.MustGet()
		*dst = managedByFromAPI(&m)
	}
}
