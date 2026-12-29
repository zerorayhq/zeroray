package adminapi

import (
	"context"
	"encoding/json"
	"sync"
	"time"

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

// GetApplicationAt is GetApplication that also returns a database clock
// reading taken before the application is read, in the same statement.
// WS3 records it as the issue time of a grant (ADR-0050 decision 5,
// ADR-0089 decision 3).
func (r Reader) GetApplicationAt(ctx context.Context, id string) (adminapi.Application, time.Time, error) {
	row, at, err := store.GetApplicationWithClock(ctx, r.S.Store.Pool, id)
	if err != nil {
		return adminapi.Application{}, at, err
	}
	a, err := r.S.applicationToAPI(row)
	return a, at, err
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

// GetSettings implements contracts.SettingsReader. It always reads the
// database, so a change, also one made on another control plane replica,
// applies to the next read: break-glass login (section 5.2), the approver
// identity provider (ADR-0069 decision 5) and every other setting read
// through the contract act on the stored value.
func (r Reader) GetSettings(ctx context.Context) (adminapi.Settings, error) {
	return r.S.GetSettingsValue(ctx)
}

// GetCachedSettings returns the settings from a copy cached for at most
// SettingsCacheTTL. It serves only WS2's session limits (idle timeout and
// absolute lifetime), read on every session touch and not security
// controls of their own (ADR-0089 decision 1); every other read uses
// GetSettings. A change made through this server's UpdateSettings is seen
// at once; a change made on another control plane replica within
// SettingsCacheTTL.
func (r Reader) GetCachedSettings(ctx context.Context) (adminapi.Settings, error) {
	return r.S.settings().get(ctx, r.S.now(), r.S.GetSettingsValue)
}

// settingsCacheInit guards the creation of Server.settingsCache.
var settingsCacheInit sync.Mutex

// settings returns the server's settings cache, creating it on first use.
func (s *Server) settings() *settingsCache {
	settingsCacheInit.Lock()
	defer settingsCacheInit.Unlock()
	if s.settingsCache == nil {
		s.settingsCache = &settingsCache{}
	}
	return s.settingsCache
}

// SettingsCacheTTL bounds how long Reader.GetCachedSettings serves settings that
// another control plane replica has changed since (ADR-0089 decision 1).
const SettingsCacheTTL = 2 * time.Second

// settingsCache is the settings copy of Reader.GetCachedSettings. The zero value
// is empty.
type settingsCache struct {
	mu      sync.Mutex
	value   adminapi.Settings
	readAt  time.Time
	valid   bool
	version uint64 // bumped by invalidate, so a read that raced a local update is not kept
}

// get returns the cached settings while they are younger than
// SettingsCacheTTL and reads them with load otherwise. A failed read is
// not cached.
func (c *settingsCache) get(ctx context.Context, now time.Time, load func(context.Context) (adminapi.Settings, error)) (adminapi.Settings, error) {
	c.mu.Lock()
	if c.valid && now.Sub(c.readAt) < SettingsCacheTTL && !now.Before(c.readAt) {
		v := c.value
		c.mu.Unlock()
		return cloneSettings(v)
	}
	version := c.version
	c.mu.Unlock()
	v, err := load(ctx)
	if err != nil {
		return v, err
	}
	c.mu.Lock()
	if c.version == version {
		c.value, c.readAt, c.valid = v, now, true
	}
	c.mu.Unlock()
	return cloneSettings(v)
}

// invalidate drops the cached copy after a local change.
func (c *settingsCache) invalidate() {
	c.mu.Lock()
	c.valid = false
	c.version++
	c.mu.Unlock()
}

// cloneSettings returns a deep copy, so that a caller that writes through
// the pointer members of its copy cannot change the cached one.
func cloneSettings(v adminapi.Settings) (adminapi.Settings, error) {
	var out adminapi.Settings
	b, err := json.Marshal(v)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(b, &out)
}
