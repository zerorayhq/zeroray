package adminapi

import (
	"context"

	adminapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/admin"
	"github.com/zerorayhq/zeroray/internal/contracts"
	"github.com/zerorayhq/zeroray/internal/controlplane/core/store"
)

// Reader implements the contracts readers over the WS1 tables for other
// workstreams (section 7.1). It returns the Admin API representation,
// which holds no secret values.
type Reader struct{ S *Server }

var (
	_ contracts.ApplicationReader           = Reader{}
	_ contracts.RayReader                   = Reader{}
	_ contracts.SettingsReader              = Reader{}
	_ contracts.ApplicationCredentialSource = (*Server)(nil)
)

func listOptions(opts contracts.ListOptions) (store.Page, error) {
	var c *string
	if opts.Cursor != "" {
		c = &opts.Cursor
	}
	var l *int
	if opts.Limit != 0 {
		l = &opts.Limit
	}
	return store.ParsePage(c, l)
}

// GetApplication implements contracts.ApplicationReader.
func (r Reader) GetApplication(ctx context.Context, id string) (adminapi.Application, error) {
	row, err := store.GetApplication(ctx, r.S.Store.Pool, id, false)
	if err != nil {
		return adminapi.Application{}, err
	}
	return r.S.applicationToAPI(row)
}

// ListApplications implements contracts.ApplicationReader.
func (r Reader) ListApplications(ctx context.Context, opts contracts.ListOptions) (contracts.Page[adminapi.Application], error) {
	var out contracts.Page[adminapi.Application]
	page, err := listOptions(opts)
	if err != nil {
		return out, err
	}
	rows, err := store.ListApplications(ctx, r.S.Store.Pool, page, store.ApplicationFilter{})
	if err != nil {
		return out, err
	}
	for _, row := range rows {
		a, err := r.S.applicationToAPI(row)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, a)
	}
	if len(rows) > 0 {
		out.NextCursor = store.NextCursor(rows[len(rows)-1].ID, len(rows), page.Limit)
	}
	return out, nil
}

// GetRayGroup implements contracts.RayReader.
func (r Reader) GetRayGroup(ctx context.Context, id string) (adminapi.RayGroup, error) {
	row, err := store.GetRayGroup(ctx, r.S.Store.Pool, id, false)
	if err != nil {
		return adminapi.RayGroup{}, err
	}
	return r.S.groupToAPI(ctx, r.S.Store.Pool, row, nil)
}

// ListRayGroups implements contracts.RayReader.
func (r Reader) ListRayGroups(ctx context.Context, opts contracts.ListOptions) (contracts.Page[adminapi.RayGroup], error) {
	var out contracts.Page[adminapi.RayGroup]
	page, err := listOptions(opts)
	if err != nil {
		return out, err
	}
	rows, err := store.ListRayGroups(ctx, r.S.Store.Pool, page, store.ManagedByFilter{})
	if err != nil {
		return out, err
	}
	counts, err := r.S.loadGroupCounts(ctx, r.S.Store.Pool)
	if err != nil {
		return out, err
	}
	for _, row := range rows {
		g, err := r.S.groupToAPI(ctx, r.S.Store.Pool, row, counts)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, g)
	}
	if len(rows) > 0 {
		out.NextCursor = store.NextCursor(rows[len(rows)-1].ID, len(rows), page.Limit)
	}
	return out, nil
}

// GetRay implements contracts.RayReader.
func (r Reader) GetRay(ctx context.Context, id string) (adminapi.Ray, error) {
	row, err := store.GetRay(ctx, r.S.Store.Pool, id, false)
	if err != nil {
		return adminapi.Ray{}, err
	}
	return r.S.rayToAPI(row), nil
}

// GetSettings implements contracts.SettingsReader.
func (r Reader) GetSettings(ctx context.Context) (adminapi.Settings, error) {
	return r.S.GetSettingsValue(ctx)
}
