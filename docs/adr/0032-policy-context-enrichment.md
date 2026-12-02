# ADR-0032: Policy context enrichment from User-Agent, Client Hints and a local GeoIP database

- **Status:** proposed
- **Date:** 2026-11-24
- **Workstream:** WS3
- **Issue:** #109

## Context

Section 5.3 says the control plane enriches the client context the data plane collects: the country from
a local MaxMind-format database, the browser and OS families parsed from the User-Agent and Client Hints,
and the time in the policy's time zone. The rules `browser`, `browser_min_version`, `os` and `country`
(section 7.3, `api/spec/policy-evaluation.md`) read the result. The specification does not say:

- which input wins when the User-Agent and the Client Hints disagree, and how browsers outside the four
  families (chrome, firefox, edge, safari) are treated, given that most Chromium- and WebKit-based browsers
  also carry a `Chrome/` or `Safari/` token;
- where the GeoIP database comes from, how it is configured and updated, and what happens without one.

## Decision

1. **Parser.** A small pure parser in `internal/policy/useragent` (no I/O, no dependency) derives the
   families. No third-party user agent library: the families are few, and a library's wider family set
   would have to be mapped back anyway.
2. **Client Hints win.** When `Sec-CH-UA-Full-Version-List` or `Sec-CH-UA` names at least one brand that is
   not a GREASE brand, the brand list decides the browser: `Microsoft Edge` is edge, otherwise `Google
   Chrome` is chrome, and a list with any other brand (Opera, Brave, Samsung Internet and so on) or only
   `Chromium` is not recognized. `Sec-CH-UA-Platform` decides the OS when it names one of the six families.
   Otherwise the User-Agent decides. Chromium reduces the User-Agent string, so the hints are the more
   precise source when present; Firefox and Safari send no hints.
3. **Unrecognized rather than guessed.** In the User-Agent, a token of another browser (for example `OPR/`,
   `SamsungBrowser/`, `HeadlessChrome/`, `Trident/`) makes the browser not recognized even if `Chrome/` or
   `Safari/` is present. Safari needs `AppleWebKit/`, `Safari/` and a numeric `Version/`. iOS variants map
   by their own tokens: `CriOS/` is chrome, `FxiOS/` is firefox, `EdgiOS/` is edge. iPadOS in desktop mode
   reports itself as macOS and is treated as macOS. A not recognized browser or OS makes the rules false
   (policy-evaluation.md section 2). Inputs are cut at 1,024 bytes.
4. **GeoIP database.** The operator supplies a MaxMind DB format file with the `country.iso_code` layout
   (GeoLite2-Country, GeoIP2-Country, GeoLite2-City, DB-IP country lite) and sets its path in the control
   plane configuration, key `policy.geoip_database`. ZeroRay ships no database, because the free
   databases have licence terms that require the operator's own account or attribution. The control plane
   reads the file into memory (not memory-mapped, so an in-place rewrite cannot corrupt lookups), checks its
   modification time every minute and loads a replaced file; a failed reload keeps the previous database.
   A configured but unreadable file stops the control plane at start, so a typo cannot silently turn
   every country rule false. Without a configured database every location is unknown and country rules
   are false, which is the deny-safe outcome of section 7.3.
5. **Address handling.** IPv4-mapped IPv6 client addresses are looked up and matched as IPv4; zones are
   dropped. A country code that is not two upper-case letters counts as unknown.
6. **Dry-run.** `POST /policies/{id}:evaluate` enriches the described context the same way: `user_agent`
   and `client_hints` (header names compared case-insensitively) are parsed, `country` replaces the GeoIP
   lookup, and without `country` the configured database is used. An `application_id` that does not exist
   answers 422; a disabled application answers `application_disabled`, as a live decision would.

## Consequences

- Browser and OS rules stay hygiene signals (section 7.3): every input is client-controlled.
- New Chromium-based browsers that send their own brand are not recognized until they are listed; that
  errs on the deny side.
- Operators who want country rules must provide and update a database. The chart can mount it from a
  volume or a Secret (WS12 follow-up).
- The control plane configuration gains a `policy` section, wired by WS1 in `cmd/controlplane`.
