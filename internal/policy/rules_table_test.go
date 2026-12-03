package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// ruleTable is the part of the WS3 table for the rule types that read the
// enriched context (FR-POL-02, api/spec/policy-evaluation.md sections 2 and
// 4.1): browser, browser_min_version, os, date_range, time_period, country,
// ip_range and mfa. User, group and webhook rules are in wsTable.
func ruleTable() []tcase {
	var cs []tcase
	add := func(name, root string, f func(*Input), want string) {
		r := ""
		reqs := "FR-POL-02"
		if want == "false" {
			r = ReasonPolicyDenied
			if strings.HasPrefix(name, "mfa/") {
				// A false mfa rule alone is refined to
				// second_factor_required (section 4.2, FR-IDN-04).
				r, reqs = ReasonSecondFactorRequired, "FR-POL-02, FR-IDN-04"
			}
		}
		cs = append(cs, tcase{name: name, reqs: reqs, root: root, in: f, want: want, reason: r})
	}
	browser := func(family string, major int) func(*Input) {
		return func(i *Input) { i.Client.Browser = &Browser{Family: family, Major: major} }
	}
	noBrowser := func(i *Input) { i.Client.Browser = nil }

	// browser
	br := `{"rule":"browser","in":["chrome","edge"]}`
	add("browser/chrome listed", br, browser("chrome", 140), "true")
	add("browser/edge listed", br, browser("edge", 120), "true")
	add("browser/firefox not listed", br, browser("firefox", 140), "false")
	add("browser/safari not listed", br, browser("safari", 18), "false")
	add("browser/not recognized", br, noBrowser, "false")
	add("browser/not recognized negated", not(br), noBrowser, "true")
	add("browser/single family", `{"rule":"browser","in":["safari"]}`, browser("safari", 17), "true")
	add("browser/all four", `{"rule":"browser","in":["chrome","firefox","edge","safari"]}`, browser("firefox", 1), "true")

	// browser_min_version
	mv := `{"rule":"browser_min_version","min":{"chrome":130,"firefox":128}}`
	add("min version/above", mv, browser("chrome", 140), "true")
	add("min version/equal", mv, browser("chrome", 130), "true")
	add("min version/below", mv, browser("chrome", 129), "false")
	add("min version/other family equal", mv, browser("firefox", 128), "true")
	add("min version/other family below", mv, browser("firefox", 115), "false")
	add("min version/family not a key", mv, browser("safari", 99), "false")
	add("min version/not recognized", mv, noBrowser, "false")
	add("min version/zero minimum", `{"rule":"browser_min_version","min":{"edge":0}}`, browser("edge", 0), "true")
	add("min version/with browser rule", all(br, mv), browser("edge", 140), "false")
	add("min version/outdated or other", anyOf(not(br), mv), browser("chrome", 100), "false")

	// os
	osr := `{"rule":"os","in":["windows","macos"]}`
	for _, c := range []struct{ os, want string }{
		{"windows", "true"}, {"macos", "true"}, {"linux", "false"}, {"ios", "false"},
		{"android", "false"}, {"chromeos", "false"}, {"", "false"},
	} {
		os := c.os
		add("os/"+map[bool]string{true: "not recognized", false: os}[os == ""], osr, func(i *Input) { i.Client.OS = os }, c.want)
	}
	add("os/mobile", `{"rule":"os","in":["ios","android"]}`, func(i *Input) { i.Client.OS = "android" }, "true")
	add("os/not mobile unknown", not(`{"rule":"os","in":["ios","android"]}`), func(i *Input) { i.Client.OS = "" }, "true")

	// date_range (policy time zone, both ends inclusive)
	at := func(s string) func(*Input) {
		return func(i *Input) { i.Time = mustTime(s) }
	}
	dr := `{"rule":"date_range","from":"2026-12-01","to":"2026-12-31"}`
	add("date range/first day", dr, at("2026-12-01T00:00:00Z"), "true")
	add("date range/last day end", dr, at("2026-12-31T23:59:59Z"), "true")
	add("date range/day before", dr, at("2026-11-30T23:59:59Z"), "false")
	add("date range/day after", dr, at("2027-01-01T00:00:00Z"), "false")
	add("date range/single day", `{"rule":"date_range","from":"2026-11-23","to":"2026-11-23"}`, nil, "true")
	add("date range/leap day", `{"rule":"date_range","from":"2028-02-29","to":"2028-02-29"}`, at("2028-02-29T12:00:00Z"), "true")
	cs = append(cs, tzCase("date range/prague already next day", "Europe/Prague", dr, "2026-11-30T23:30:00Z", "true"))
	cs = append(cs, tzCase("date range/new york still previous day", "America/New_York", dr, "2027-01-01T03:00:00Z", "true"))
	cs = append(cs, tzCase("date range/tokyo already past", "Asia/Tokyo", dr, "2026-12-31T16:00:00Z", "false"))

	// time_period (section 2.1 of policy-evaluation.md); 2026-11-23 is a Monday.
	tp := `{"rule":"time_period","days":["mon","tue","wed","thu","fri"],"from":"07:00","to":"19:00"}`
	add("time/inside", tp, at("2026-11-23T10:00:00Z"), "true")
	add("time/at start", tp, at("2026-11-23T07:00:00Z"), "true")
	add("time/before start", tp, at("2026-11-23T06:59:59Z"), "false")
	add("time/at end excluded", tp, at("2026-11-23T19:00:00Z"), "false")
	add("time/last minute", tp, at("2026-11-23T18:59:59Z"), "true")
	add("time/weekend", tp, at("2026-11-22T10:00:00Z"), "false")
	add("time/friday", tp, at("2026-11-27T12:00:00Z"), "true")
	add("time/saturday", tp, at("2026-11-28T12:00:00Z"), "false")
	wrap := `{"rule":"time_period","days":["fri"],"from":"22:00","to":"06:00"}`
	add("time/wrap friday night", wrap, at("2026-11-27T23:00:00Z"), "true")
	add("time/wrap saturday morning", wrap, at("2026-11-28T05:59:00Z"), "true")
	add("time/wrap saturday after end", wrap, at("2026-11-28T06:00:00Z"), "false")
	add("time/wrap friday morning", wrap, at("2026-11-27T05:00:00Z"), "false")
	add("time/wrap saturday night", wrap, at("2026-11-28T23:00:00Z"), "false")
	add("time/wrap sunday from saturday list", `{"rule":"time_period","days":["sat"],"from":"20:00","to":"02:00"}`, at("2026-11-29T01:00:00Z"), "true")
	add("time/wrap monday from sunday list", `{"rule":"time_period","days":["sun"],"from":"20:00","to":"02:00"}`, at("2026-11-23T01:00:00Z"), "true")
	full := `{"rule":"time_period","days":["mon"],"from":"08:00","to":"08:00"}`
	add("time/equal from to monday", full, at("2026-11-23T23:00:00Z"), "true")
	add("time/equal from to tuesday before", full, at("2026-11-24T07:59:00Z"), "true")
	add("time/equal from to tuesday at", full, at("2026-11-24T08:00:00Z"), "false")
	add("time/equal from to monday before", full, at("2026-11-23T07:59:00Z"), "false")
	end := `{"rule":"time_period","days":["mon"],"from":"18:00","to":"24:00"}`
	add("time/to 24:00 last minute", end, at("2026-11-23T23:59:59Z"), "true")
	add("time/to 24:00 next day", end, at("2026-11-24T00:00:00Z"), "false")
	add("time/whole day", `{"rule":"time_period","days":["mon"],"from":"00:00","to":"24:00"}`, at("2026-11-23T00:00:00Z"), "true")
	add("time/minute resolution", `{"rule":"time_period","days":["mon"],"from":"10:00","to":"10:01"}`, at("2026-11-23T10:00:59Z"), "true")
	cs = append(cs, tzCase("time/prague window", "Europe/Prague", tp, "2026-11-23T06:30:00Z", "true"))
	cs = append(cs, tzCase("time/prague evening closed", "Europe/Prague", tp, "2026-11-23T18:30:00Z", "false"))
	cs = append(cs, tzCase("time/new york evening still open", "America/New_York", tp, "2026-11-23T23:30:00Z", "true"))
	cs = append(cs, tzCase("time/new york monday night is utc tuesday", "America/New_York", tp, "2026-11-24T02:00:00Z", "false"))
	// Daylight saving: Europe/Prague skips 02:00-03:00 on 2026-03-29 and
	// repeats 02:00-03:00 on 2026-10-25 (both Sundays).
	dst := `{"rule":"time_period","days":["sun"],"from":"02:00","to":"03:00"}`
	cs = append(cs, tzCase("time/dst skipped hour never matches", "Europe/Prague", dst, "2026-03-29T01:00:00Z", "false"))
	cs = append(cs, tzCase("time/dst repeated hour first", "Europe/Prague", dst, "2026-10-25T00:30:00Z", "true"))
	cs = append(cs, tzCase("time/dst repeated hour second", "Europe/Prague", dst, "2026-10-25T01:30:00Z", "true"))

	// country
	cr := `{"rule":"country","in":["CZ","SK"]}`
	country := func(c string) func(*Input) { return func(i *Input) { i.Client.Country = c } }
	add("country/listed", cr, country("CZ"), "true")
	add("country/second listed", cr, country("SK"), "true")
	add("country/not listed", cr, country("DE"), "false")
	add("country/unknown", cr, country(""), "false")
	add("country/unknown negated", not(cr), country(""), "true")
	add("country/lower case is not a code", cr, country("cz"), "false")

	// ip_range
	ipr := `{"rule":"ip_range","in":["10.20.0.0/16","2001:db8:1::/48"]}`
	ip := func(s string) func(*Input) {
		return func(i *Input) {
			i.Client.IP = netip.Addr{}
			if s != "" {
				i.Client.IP = netip.MustParseAddr(s)
			}
		}
	}
	add("ip/inside v4", ipr, ip("10.20.3.4"), "true")
	add("ip/network address", ipr, ip("10.20.0.0"), "true")
	add("ip/broadcast", ipr, ip("10.20.255.255"), "true")
	add("ip/outside v4", ipr, ip("10.21.0.1"), "false")
	add("ip/inside v6", ipr, ip("2001:db8:1:ff::1"), "true")
	add("ip/outside v6", ipr, ip("2001:db8:2::1"), "false")
	add("ip/mapped v4", ipr, ip("::ffff:10.20.1.1"), "true")
	add("ip/unknown", ipr, ip(""), "false")
	add("ip/host route", `{"rule":"ip_range","in":["198.51.100.23/32"]}`, nil, "true")
	add("ip/everything v4", `{"rule":"ip_range","in":["0.0.0.0/0"]}`, ip("203.0.113.1"), "true")
	add("ip/v4 range does not match v6", `{"rule":"ip_range","in":["0.0.0.0/0"]}`, ip("2001:db8::1"), "false")
	add("ip/office or vpn", anyOf(ipr, cr), func(i *Input) { i.Client.IP = netip.MustParseAddr("192.0.2.1"); i.Client.Country = "CZ" }, "true")

	// mfa
	acr := func(a string) *string { return &a }
	mfa := `{"rule":"mfa","methods":["otp","hwk"]}`
	add("mfa/otp", mfa, nil, "true")
	add("mfa/password only", mfa, func(i *Input) { i.Subject.AMR = []string{"pwd"} }, "false")
	add("mfa/no claims", mfa, func(i *Input) { i.Subject.AMR = nil; i.Subject.ACR = nil }, "false")
	add("mfa/hardware key", mfa, func(i *Input) { i.Subject.AMR = []string{"hwk"} }, "true")
	add("mfa/acr listed", `{"rule":"mfa","acr":["phr","phrh"]}`, func(i *Input) { i.Subject.ACR = acr("phrh") }, "true")
	add("mfa/acr not listed", `{"rule":"mfa","acr":["phr"]}`, func(i *Input) { i.Subject.ACR = acr("1") }, "false")
	add("mfa/acr missing", `{"rule":"mfa","acr":["phr"]}`, func(i *Input) { i.Subject.ACR = nil }, "false")
	add("mfa/methods or acr", `{"rule":"mfa","methods":["fido"],"acr":["phr"]}`, func(i *Input) { i.Subject.AMR = []string{"pwd"}; i.Subject.ACR = acr("phr") }, "true")
	add("mfa/case sensitive", `{"rule":"mfa","methods":["OTP"]}`, nil, "false")

	// Combinations of context rules with the logical operators.
	add("combo/specification example shape", all(gT, anyOf(ipr, all(cr, mfa)), tp),
		func(i *Input) { i.Client.IP = netip.MustParseAddr("192.0.2.1"); i.Client.Country = "SK" }, "true")
	add("combo/managed browser on desktop", all(br, mv, osr), func(i *Input) { i.Client.Browser = &Browser{"chrome", 135}; i.Client.OS = "windows" }, "true")
	add("combo/managed browser on mobile", all(br, mv, osr), func(i *Input) { i.Client.Browser = &Browser{"chrome", 135}; i.Client.OS = "android" }, "false")
	add("combo/temporary contractor", all(uT, dr), at("2026-12-15T12:00:00Z"), "true")
	add("combo/temporary contractor expired", all(uT, dr), at("2027-01-15T12:00:00Z"), "false")

	// temporary_access (FR-POL-08, priority L, ADR-0069): true only while a
	// grant is active, not_before inclusive and not_after exclusive.
	ta := `{"rule":"temporary_access","max_hours":4}`
	grant := func(from, to string) func(*Input) {
		return func(i *Input) {
			i.TemporaryGrants = append(i.TemporaryGrants, TemporaryGrant{ID: "g", NotBefore: mustTime(from), NotAfter: mustTime(to)})
		}
	}
	addTA := func(name, root string, f func(*Input), want string) {
		r := ""
		if want == "false" {
			r = ReasonPolicyDenied
		}
		cs = append(cs, tcase{name: name, reqs: "FR-POL-08", root: root, in: f, want: want, reason: r})
	}
	addTA("temporary access/no grant", ta, nil, "false")
	addTA("temporary access/active grant", ta, grant("2026-11-23T09:00:00Z", "2026-11-23T11:00:00Z"), "true")
	addTA("temporary access/starts now", ta, grant("2026-11-23T10:00:00Z", "2026-11-23T11:00:00Z"), "true")
	addTA("temporary access/ends now", ta, grant("2026-11-23T08:00:00Z", "2026-11-23T10:00:00Z"), "false")
	addTA("temporary access/not yet valid", ta, grant("2026-11-23T10:00:01Z", "2026-11-23T11:00:00Z"), "false")
	addTA("temporary access/default max hours", `{"rule":"temporary_access"}`, grant("2026-11-23T09:00:00Z", "2026-11-23T11:00:00Z"), "true")
	addTA("temporary access/negated without grant", not(ta), nil, "true")
	addTA("temporary access/with group", all(gT, ta), grant("2026-11-23T09:00:00Z", "2026-11-23T11:00:00Z"), "true")
	addTA("temporary access/grant does not bypass group", all(gF, ta), grant("2026-11-23T09:00:00Z", "2026-11-23T11:00:00Z"), "false")
	addTA("temporary access/standing or grant", anyOf(uT, ta), nil, "true")
	return cs
}

func mustTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(fmt.Sprintf("time %q: %v", s, err))
	}
	return t
}

// tzCase is a case whose document carries a time zone; the root is wrapped
// with the timezone member by TestWS3Table through the tz field.
func tzCase(name, tz, root, at, want string) tcase {
	r := ""
	if want == "false" {
		r = ReasonPolicyDenied
	}
	return tcase{name: name, reqs: "FR-POL-02", root: root, tz: tz, in: func(i *Input) { i.Time = mustTime(at) }, want: want, reason: r}
}
