# ZeroRay admin UI (WS7)

The admin console (specification section 5.8): dashboard, applications and policy assignment, policies and
sub-policies with the visual tree editor, JSON view and dry run, webhook endpoints, ray groups,
rays and enrollment tokens, identity providers, certificates, sessions, the audit log with chain
verification, session recordings with search and replay, SIEM export, system settings, administrator role
mappings and API tokens, and (priority L, [ADR-0069](../../docs/adr/0069-time-limited-access-requests.md)) access
requests and temporary grants. React, TypeScript, Vite and TanStack Query over the Admin API (IF-1).

## Commands

```sh
npm ci
npm run build          # string check, help check, type check, Vite build into dist/app
npm test               # unit tests (node --test): catalog, policy model, recording parser, UI kit
npm run e2e            # Playwright suite against the stateful IF-1 fake (needs Go and a build)
E2E_BROWSERS=chromium npm run e2e
go test ./web/admin    # handler, headers, role table matches the contract
```

`npm run check` runs everything except the Playwright suite.

## Layout

- `src/generated/operations.ts`: every IF-1 operation with its roles, generated from the contract
  (`UPDATE_GENERATED=1 go test ./web/admin -run TestOperationsMatchContract`). `src/auth.ts` decides from
  it which controls a role sees (section 5.9).
- `src/resources/`: one declarative definition per Admin API resource (columns, filters, form fields,
  actions); `src/pages/ResourcePages.tsx` renders list, create and detail pages from it, with the `412`
  merge prompt in `src/components/ResourceForm.tsx`. Applications, policies and ray groups that an external
  tool manages (`managed_by`, [ADR-0085](../../docs/adr/0085-kubernetes-operator-and-ingress-adapter.md)
  decision 8) show "Managed by <tool>" with the tool's reference on list and detail pages, and every change
  (form save, policy save, policy assignment) or delete of one waits for a warning and an explicit confirmation
  (`src/components/Managed.tsx`); the keep-mine re-save after a `412` checks the marker of the latest item, so a
  tool that claims the resource during the edit is noticed. No form field writes the marker, so no merge patch carries it, whole or in
  part (`src/resources/managed.test.ts`). List filters live in the URL query
  (`src/resources/listQuery.ts`), so filtered lists can be linked to
  ([ADR-0068](../../docs/adr/0068-recording-usability-in-the-admin-ui.md)).
- `src/policy/`: the policy model and validator (mirrors `api/schema/policy.json`), the tree editor and the
  dry run; `src/pages/PolicyPage.tsx` adds the JSON view, versions and the merge prompt.
- `src/access/`: time-limited access (FR-ADM-05, FR-POL-08 to FR-POL-10, priority L,
  [ADR-0069](../../docs/adr/0069-time-limited-access-requests.md)): the access request queue (the pending queue is
  loaded in full up to 1,000 rows and sorted oldest decision deadline first) with approve (optionally shorter) and reject dialogs, the temporary grants with revoke,
  the pending badge of the navigation (`pending_count`, polled every 30 s for roles that may decide) and the
  pure logic in `model.ts`. Buttons follow each resource's `allowed_actions`, so nobody is offered a decision on
  their own request; an Access Approver sees only these two pages and lands on the queue. `approverIdp.tsx`
  covers the approver identity provider (ADR-0069 decision 5, amendment #147): the warning under the setting on
  the settings page and the notice above the queue for `decisions_blocked_reason` (read from the same call as the
  badge), which names the approver provider only for roles that may read the settings and identity providers.
- `src/recording/`: the IF-10 parser and canvas player (ADR-0031), the event timeline derived from the
  recording (`events.ts`) and the links between audit events, sessions and recordings (`links.ts`,
  [ADR-0068](../../docs/adr/0068-recording-usability-in-the-admin-ui.md)).
- `src/i18n/`: the catalogs in English, German, Italian, Russian, Bulgarian, Czech and Romanian (Moldova); `help/<language>/`: the context help of every page ([ADR-0057](../../docs/adr/0057-additional-ui-languages.md)).
- `assets.go`: the Go package the control plane mounts
  ([ADR-0031](../../docs/adr/0031-admin-ui-build-routing-and-player.md)).
- `e2e/`: Playwright specs; `e2e/server/`: a Go test that serves the embedded build and proxies the Admin
  API to `fakes.StartAdminAPI`, with a per-test in-memory store seeded from the contract examples, ETags,
  the role matrix (four roles, with Access Approver) and the recording samples. Access requests and temporary grants
  are seeded relative to the current time, get their derived status and the caller's `allowed_actions`, and
  `POST /__e2e/fail/<operationId>` makes the next call of an operation answer with a given problem (for refusals
  such as `self_decision_forbidden` under another login that the store cannot reach). The store applies the approver
  identity provider rule like `contracts.EffectiveApproverIdp` (every e2e principal signs in through the seeded
  provider); `POST /__e2e/seed/managed-by` marks an application, policy or ray group as managed by a tool (the
  store replaces a `managed_by` in a merge patch as a whole, ADR-0085), `POST /__e2e/seed/identity-provider` adds a provider and `POST /__e2e/person-key-missing` takes the
  principals' person identifier away. New enrollment tokens record two CA fingerprints (ADR-0094);
  `POST /__e2e/ca-fingerprints {"fingerprints":[]}` sets others, or none for a control plane older than ADR-0094. Every response the store produces is validated against the
  contract, and every test fails on a contract violation, a CSP violation or a request to another origin.

## Dependencies

Runtime: React, React DOM, TanStack Query and openapi-fetch, the same versions as the portal. Development
only: TypeScript, Vite, the React plugin and Playwright.

Weak-copyleft development tools, unmodified and never shipped in the build (licence exception in section
10 of the specification):

| Package | Licence | Use |
| --- | --- | --- |
| `@axe-core/playwright` 4.14.1 | MPL-2.0 | accessibility checks in the Playwright tests |
| `axe-core` 4.14.1 | MPL-2.0 | rule engine of `@axe-core/playwright` |
| `lightningcss` 1.33.0 | MPL-2.0 | CSS tool that Vite installs; used at build time only |
