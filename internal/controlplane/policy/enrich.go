package policy

import (
	"net/netip"

	edgev1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/edge/v1"
	"github.com/zerorayhq/zeroray/internal/policy"
	"github.com/zerorayhq/zeroray/internal/policy/useragent"
)

// enricher turns the client context the data plane collects (client IP,
// User-Agent, Client Hints) into the enriched context the rules read
// (specification section 5.3, api/spec/policy-evaluation.md section 4.1):
// country from the local GeoIP database, browser and OS families from the
// User-Agent and Client Hints. Time zones are resolved by the library from
// the document's timezone member.
type enricher struct {
	countries CountryLookup // nil: every location is unknown
}

// client builds the enriched client context. country, when not empty,
// replaces the GeoIP lookup (the dry-run override).
func (e enricher) client(ip netip.Addr, userAgent string, hints map[string]string, country string) policy.Client {
	c := policy.Client{IP: ip}
	ua := useragent.Parse(userAgent, hints)
	if ua.Browser != nil {
		c.Browser = &policy.Browser{Family: ua.Browser.Family, Major: ua.Browser.Major}
	}
	c.OS = ua.OS
	switch {
	case country != "":
		c.Country = country
	case e.countries != nil && ip.IsValid():
		c.Country = e.countries.Country(ip)
	}
	return c
}

// requestClient enriches an Edge API request context.
func (e enricher) requestClient(rc *edgev1.RequestContext) policy.Client {
	return e.client(clientAddr(rc), rc.GetUserAgent(), rc.GetClientHints(), "")
}
