package store

// ManagedBy is the ownership marker of an application or a ray group
// (columns managed_by_tool and managed_by_id, ADR-0085 decision 8). The
// store keeps it as data; nothing restricts writes to a marked row.
type ManagedBy struct {
	Tool string
	// ID is the tool's opaque reference; nil when the marker has none.
	ID *string
}

func (m *ManagedBy) tool() *string {
	if m == nil {
		return nil
	}
	return &m.Tool
}

func (m *ManagedBy) id() *string {
	if m == nil {
		return nil
	}
	return m.ID
}

// scanManagedBy builds the marker from its two nullable columns; a row
// without a tool is unmarked (the migration refuses an id without one).
func scanManagedBy(tool, id *string) *ManagedBy {
	if tool == nil {
		return nil
	}
	return &ManagedBy{Tool: *tool, ID: id}
}

// ManagedByFilter narrows a list to the rows whose marker members equal
// the given values exactly; a nil member does not filter. Members combine
// with AND (admin.yaml parameters managed_by_tool and managed_by_id).
type ManagedByFilter struct {
	Tool, ID *string
}
