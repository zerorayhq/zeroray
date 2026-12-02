package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// CountryLookup geolocates a client IP to an ISO 3166-1 alpha-2 code for the
// country rule (specification section 5.3). It returns "" when the location
// is unknown, which makes the country rule false.
type CountryLookup interface {
	Country(ip netip.Addr) string
}

// GeoIP reads a local MaxMind-format database (GeoLite2-Country,
// GeoIP2-Country, GeoLite2-City, DB-IP country lite or any database with the
// same country.iso_code layout), as section 5.3 requires: no lookup leaves
// the control plane. The operator supplies and updates the file (ADR-0032);
// the policy service re-opens it when its modification time changes, so a
// sidecar or cron job can replace it without a restart.
type GeoIP struct {
	path string

	mu      sync.RWMutex
	reader  *maxminddb.Reader
	modTime time.Time
	size    int64
}

var isoCode = regexp.MustCompile(`^[A-Z]{2}$`)

// OpenGeoIP opens the database at path. A missing or unreadable file is an
// error: an operator who configured a database expects country rules to
// work, so the control plane refuses to start instead of silently treating
// every location as unknown.
func OpenGeoIP(path string) (*GeoIP, error) {
	g := &GeoIP{path: path}
	if _, err := g.Reload(); err != nil {
		return nil, err
	}
	return g, nil
}

// Reload re-opens the database when the file changed since the last load.
// It reports whether a new database was loaded. On error the previous
// database stays in use.
func (g *GeoIP) Reload() (bool, error) {
	fi, err := os.Stat(g.path)
	if err != nil {
		return false, fmt.Errorf("geoip database: %w", err)
	}
	g.mu.RLock()
	same := g.reader != nil && fi.ModTime().Equal(g.modTime) && fi.Size() == g.size
	g.mu.RUnlock()
	if same {
		return false, nil
	}
	// FromBytes, not Open: the file is replaced in place by update tools,
	// and a memory-mapped reader would see a half-written file.
	data, err := os.ReadFile(g.path)
	if err != nil {
		return false, fmt.Errorf("geoip database: %w", err)
	}
	r, err := maxminddb.OpenBytes(data)
	if err != nil {
		return false, fmt.Errorf("geoip database %s: %w", g.path, err)
	}
	if r.Metadata.IPVersion != 6 && r.Metadata.IPVersion != 4 {
		return false, errors.New("geoip database: unsupported IP version")
	}
	g.mu.Lock()
	g.reader, g.modTime, g.size = r, fi.ModTime(), fi.Size()
	g.mu.Unlock()
	return true, nil
}

// Country implements CountryLookup.
func (g *GeoIP) Country(ip netip.Addr) string {
	if g == nil || !ip.IsValid() {
		return ""
	}
	g.mu.RLock()
	r := g.reader
	g.mu.RUnlock()
	if r == nil {
		return ""
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	res := r.Lookup(ip.Unmap().WithZone(""))
	if !res.Found() || res.Decode(&rec) != nil || !isoCode.MatchString(rec.Country.ISOCode) {
		return ""
	}
	return rec.Country.ISOCode
}
