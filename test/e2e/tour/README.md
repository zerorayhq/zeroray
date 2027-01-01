# Feature tour (WS13, ADR-0061)

The feature tour walks every user-visible feature of an **existing
installation** the way its users do: an end user signs in with a security
key or a one-time code, opens applications, is refused where the policy says
so; administrators of each role work in the admin UI. Each feature ends with
pass, fail, not run, not implemented, not applicable or quarantined, with
evidence, and failures are written in a form agents can triage.

It runs against any installation: a single-node install, the k3d
environment of CI, a release pipeline's environment. What the installation is
and offers comes from a **profile**, the test accounts from a **secrets
file**. Nothing about a particular installation is in the scenarios.

| Path | Content |
| --- | --- |
| `catalogue/<area>.yaml` | The features: one entry per user-visible feature, in plain language, with requirement IDs, roles, capabilities and the product surface it covers (`schema/catalogue.schema.json`) |
| `catalogue/data/*.yaml` | Data tables of data-driven features (for example the policy dry-run cases) |
| `catalogue/excluded.yaml` | V1 requirements no tour feature can cover, each with a reason |
| `scenarios/<area>/<feature>.spec.ts` | One Playwright spec per active feature |
| `framework/` | Profile and secrets, sign-in at the identity provider, sessions, Admin and portal API clients, start-up probe, run scoping and sweeper, reporter |
| `profiles/*.yaml` | Install profiles (`schema/profile.schema.json`) |
| `coverage/`, `../cmd/tourcoverage/` | The tour-coverage guard (Go) |
| `bin/tour.mjs` | Command line |
| `kit/`, `../cmd/tourkit/`, `../cmd/tourprepare/` | Tour kit services of the k3d profile: echo target, webhook stub, syslog sink, and the applications behind the kit ray ([kit/README.md](kit/README.md)) |
| `unit/`, `bin/test_*.py` | Unit tests of the framework and the account script (`npm run unit`) |

## Running

```sh
cd test/e2e/tour
npm ci
npx playwright install chromium        # once; plus msedge, firefox, webkit if used
UXT_SECRETS_FILE=~/secrets/tour.yaml npm run tour -- run --profile my-install.yaml   # a copy of profiles/example.yaml
```

| Option | Variable | Meaning |
| --- | --- | --- |
| `--profile <name\|file>` | `UXT_PROFILE` | A name under `profiles/` or a path to a profile file |
| `--secrets <file>` | `UXT_SECRETS_FILE` | Accounts by role (JSON or YAML, `schema/secrets.schema.json`); keep it outside the repository |
| `--level smoke\|full` | `UXT_LEVEL` | `smoke` (default, also for mutable profiles) reads and signs in only; `full` also creates and deletes run-scoped data and is refused unless the profile says `mutable: true` |
| `--only <ids>` | `UXT_ONLY` | Comma-separated feature IDs |
| `--area <area>` | `UXT_AREA` | One catalogue area |
| `--browsers <list>` | `UXT_BROWSERS` | `chrome`, `edge`, `firefox`, `webkit`; default the profile's, else `chrome` |
| `--evidence failures\|full` | `UXT_EVIDENCE` | Traces and videos of failures only (default) or of every feature |
| `--include-quarantined` | `UXT_INCLUDE_QUARANTINED=1` | Also run quarantined features |
| `--require-all-pass` | `UXT_REQUIRE_ALL_PASS=1` | Strict gate for release runs: every feature must pass; not run, not implemented and not applicable fail the run, and so does a run narrowed with `--only` or `--area` |
| `--output <dir>` | `UXT_OUTPUT_DIR` | Results directory, default `tour-results/` |
| | `UXT_STATE_DIR` | Run state outside the repository (TOTP secrets, registered security keys, cached sessions); default `bin/tour/state` of the repository (ignored by git) |
| | `UXT_LOGS_CMD` | Optional shell command that prints component logs for `UXT_FROM`..`UXT_TO` (ISO times); its masked output is attached to each failure |
| | `UXT_RUN_ID` | Fixed run ID instead of a new one |
| | `UXT_SWEEP=off` | Skip removing stale run-scoped data at the start of a full run |

`tour list` prints the catalogue with status and level. `tour sweep`
removes run-scoped data older than 24 hours without running features.

Every profile field can also be set with `UXT_<FIELD>` (upper case; lists
comma-separated, `UXT_EXISTING_APPS` as JSON), so a pipeline can run the
tour without a profile file. The exceptions are `scope`, `runs_elsewhere` and
`allow_not_run`, which decide what the gates count; only a profile file sets
them:

```sh
UXT_PORTAL_URL=https://portal.example.test UXT_ADMIN_URL=https://admin.example.test \
UXT_IDP_ISSUER=https://keycloak.example.test/realms/zeroray \
UXT_SECRETS_FILE=/run/secrets/tour.json npm run tour -- run
```

### What a run does

1. **Probe** (global setup): the portal, the admin login options and the
   identity provider's discovery document must answer, and the issuer must
   match the profile. The System Administrator signs in once; the product
   version is read from the dashboard and checked against `expect_version`,
   the profile's `existing_apps` must exist. A failed probe ends the run
   with every feature not run, so a broken installation never shows as
   hundreds of failures.
2. **Capabilities**: the profile's `capabilities` plus those that follow
   from it (`existing-http-app` and `existing-remote-app` from
   `existing_apps`, `echo-target` from an existing application marked
   `kit: echo`, `totp-user` from a TOTP account, `webauthn-user` from a
   stored security key in the secrets, `siem-sink` and `webhook-stub` from
   their URLs, `kit-hook` from the profile's kit hook `kit_cmd`, `acme` from
   `acme_directory` and `acme_domain`, `keycloak-admin`, `break-glass` and
   `target-account` from the secrets). A
   profile whose identity provider asks the accounts for a security key
   declares `webauthn-user` itself (the key is then registered on the first
   sign-in). `long-running` is only ever declared: it admits features
   that wait more than ten minutes, such as the expiry of a 15-minute
   temporary grant. A feature that needs a missing capability is **not run**,
   never passed. A profile can list `expect_capabilities`: when one of them
   is missing, the probe fails, so a broken kit cannot quietly turn active
   features into not run.
3. **Sweep** (level full): run-scoped objects (`uxt-<yyyymmddhhmm>-<hex4>-…`)
   older than 24 hours are deleted, identity providers by `display_name`. Before
   that, the approver identity provider setting is cleared to null when it names
   a run-scoped provider of a run that started more than an hour ago, so a
   crashed `access-requests.approver-idp` run does not leave approvals blocked.
   An enabled run-scoped identity provider (`login.provider-choice`,
   `access-requests.approver-idp-ambiguous`) is offered on the login pages,
   so it is removed after an hour instead of 24 hours. With `keycloak_admin`
   the sweeper also removes run-scoped groups and users of crashed runs at
   the identity provider.
4. **Features** run one at a time. Concurrent runs against one installation
   are not supported: several features change global settings for their
   duration, and the one-hour rule above would remove another run's enabled
   providers. Every object a feature creates is named
   with the run ID and removed by the feature's cleanup, also when it fails.
5. **Teardown** (level full): what a feature left behind, for example after
   hitting its timeout, which skips its cleanup: this run's enabled
   identity providers (the approver identity provider setting is reset to
   null first if it names one) and this run's groups and users at the
   identity provider. Failures there are logged and do not change the result.

### Sign-in

The tour signs in through the real identity provider. It never uses direct
grants or test back doors.

- **Security key** (default second factor): Chromium and Edge get a
  virtual authenticator (CTAP2, USB, resident key, no user verification).
  The account's credential comes from the secrets file, or is registered on
  the first sign-in and kept in the state directory (`webauthn.json`), so
  later runs use the same key. That file must match the identity provider:
  after a reinstall (a new realm), or when you re-run locally against
  another installation, delete `webauthn.json` (and `totp.env`) from the
  state directory, or the sign-in offers a key the realm does not know.
- **One-time code**: the TOTP seed from the secrets file, or the secret the
  identity provider shows on first enrolment, kept in the state directory.
- Firefox and WebKit have no virtual authenticator: give those roles a TOTP
  account under `<role>@firefox` or `<role>@webkit` (the fallback role
  `zeroray-totp` of the realm). The k3d install does this for the allowed
  user (`bin/keycloak-accounts.py`: every `--security-key` role gets a TOTP
  twin `<account>-totp` in the same groups).

The sign-in runs in a separate process without tracing, and its pages are
never screenshotted, so passwords and seeds cannot reach traces, videos or
screenshots. The resulting session is reused by the traced feature, cached
per run in the state directory (mode 600) and deleted at the end.

### Results

`tour-results/` holds:

- `report.md` and `report.html`: one row per feature (and per matrix or
  data row) with outcome, requirements, owning workstream, duration, reason
  and evidence links; then the steps of each failure.
- `failures.json` (`schema/failures.schema.json`, `zeroray.tour-failures/v1`):
  each failure with feature ID, variant, browser, requirements, owner
  (workstream and agent), failed step, expected and actual values, masked
  error, a fingerprint stable across runs, evidence paths and logs. This is
  the input for agents that fix failures.
- `results.json` (Playwright JSON), `junit.xml`, `run.json` and
  `evidence/<feature>-<browser>/` (step screenshots, traces, videos).

The exit code is non-zero when a feature failed. Not run and not
implemented features do not fail a run; the report counts them, with two
exceptions that the report's `Gate:` line names:

- **Not-run guard**: a profile with `expect_run: true` (such as `k3d`)
  fails the run when an active feature is not run, unless the profile's
  `allow_not_run` names it with a reason or the run was narrowed with
  `--only` or `--area`. Features of level `full` skipped in a smoke run do
  not count. The tour-coverage guard checks the same profile statically:
  every active feature's `needs` must be among its capabilities, or the
  feature must be in `allow_not_run`.
- **Strict gate** (`--require-all-pass`, `UXT_REQUIRE_ALL_PASS=1`): every
  feature must pass, and a run narrowed with `--only` or `--area` fails the
  gate, because it cannot show that. This is the release gate of NFR-QA-02;
  pull request CI does not enable it. When the profile cannot be loaded,
  the reporter says that the not-run guard is off.

A profile with a `scope` answers for those features only: the run selects
them, and both gates apply to them as to a whole catalogue. A profile that
hands features to such a profile with `runs_elsewhere` leaves them out of
its own gates (the report prints a hint). This is how features that need an
installation the end-to-end job does not build are gated by another job
(ADR-0061, amendment of 2026-12-05).

Traces, videos and `results.json` of failures can contain short-lived
session material (session cookies, CSRF tokens, the run's object names) of
the installation under test. On the k3d cluster of CI that material belongs
to a disposable installation that is deleted at the end of the job; for a
long-lived installation keep the default `--evidence failures` and treat the
results directory as confidential.

### In CI on k3d (NFR-QA-02)

The end-to-end workflow (`.github/workflows/e2e.yml`, on `main` and on pull
requests labelled `full-e2e`) runs the tour in the same job and on the same
k3d cluster as the Go end-to-end flows, after them: profile `k3d`, level
`full`, Chromium. The step fails when any active feature fails; the
artifact `feature-tour` holds `report.html`, `report.md`, `failures.json`,
`results.json`, `junit.xml`, `run.json` and the evidence of failures, and
`report.md` is also the job summary. Component logs of each failure's time
window come from `kubectl logs` and the kit's containers (`UXT_LOGS_CMD`).
The profile sets `expect_run: true`, so an active feature that is not run
fails the step. A manual run of the workflow with the input
`tour_require_all_pass` sets `UXT_REQUIRE_ALL_PASS=1` for the strict release
gate.

Features that need more than this installation run in the **nightly
workflow** (`.github/workflows/nightly.yml`, every night on `main`, on
demand, and on pull requests labelled `nightly-e2e`). The k3d profile hands
them over with `runs_elsewhere`; today those are
`monitoring.prometheus-operator` and `monitoring.security-metrics`, run by
profile `k3d-monitoring`: the same
install plus kube-prometheus-stack (`deploy/ci/nightly/`: the Prometheus
Operator, Prometheus, Grafana with its dashboard sidecar and anonymous
viewing), the chart with `metrics.enabled` and every monitoring switch, and
port-forwards of Prometheus to `localhost:19090` and Grafana to
`localhost:13000`. That job runs the tour at level `full` with
`--require-all-pass`, so a feature of the profile's scope that does not
pass fails it; the artifact is `feature-tour-nightly`.

The same workflow's job `single-node` runs the real single-node installer
(`deploy/single-node/install.sh`) on the runner, with `*.zeroray.test` in
`/etc/hosts` and a private CA made for the run
(`deploy/ci/nightly/single-node.sh`), and then the tour with profile
`single-node` (capability `single-node-front`) at level `smoke` with
`--require-all-pass`. The k3d profile hands it
`login.single-node-identity-provider-pages`; the artifact is
`feature-tour-nightly-single-node`.

The same workflow's job `browsers` runs the tour in the **other browsers
of FR-ACC-01** (issue #268): one k3d install as in the end-to-end job (with
the kit and the Kubernetes operator), flows A and B of `test/e2e/browser`,
then the tour with profile `k3d-browsers` at level `full` once per browser,
Firefox, WebKit and Edge one after another, each with its own run ID and
report (`bin/e2e/tour-<browser>/`, artifact `feature-tour-browsers`, one
section per browser in the job summary) and one shared state directory. The
profile extends `k3d` and drops `long-running`: `access-requests.expiry`
(a 15-minute wait for a server-side timer) runs in Chrome only and is
excused in `allow_not_run`; every other active feature must run, or the
not-run guard fails the job. `login.portal-security-key` is not applicable
in Firefox and WebKit (catalogue `browsers: [chrome, edge]`), and the
features handed to `k3d-monitoring` and `single-node` run in Chrome only.
WebKit notes the admin UI's HSTS header (`includeSubDomains` on
`localhost`) although the certificate is self-signed, and would then upgrade
the plain-HTTP Keycloak of k3d to HTTPS; in WebKit the tour removes that
header where it covers a plain-HTTP identity provider
(`framework/hsts.ts`, ADR-0061 amendment of 2026-12-22).

The install also deploys the **tour kit** ([kit/README.md](kit/README.md)):
an echo target behind a kit ray, the SSH, Telnet, VNC and RDP targets as
existing applications, a webhook stub and a TLS syslog sink in namespace
`zeroray-tourkit`, reachable from the runner on `http://localhost:18091`,
and a self-signed certificate (`Tour kit certificate`) for the certificate
list. The profile's kit hook `kit/k3d-hook.sh` (`kit_cmd`, capability
`kit-hook`; the profile also declares `kit-ray`, because this hook runs
ray containers on the runner and reads the kit ray's state there) makes
changes no API offers, only on the cluster named in
`ZERORAY_E2E_KUBE_CONTEXT`: `recording-storage stop|start` scales the
bundled MinIO to zero and back for `recordings.required-mode`; `ray-start`,
`ray-kill` and `ray-stop` run run-scoped ray containers (the enrollment
token only in the environment) next to their own sample web target for the
ray features, and `ray-target-host` names a ray's target so that an answer
maps to the ray; `dataplane-add` and `dataplane-remove` add and remove a
disposable data plane replica; `restart` restarts the data plane or the
control plane; `kit-drive-files` lists the files on the kit ray's RDP
session drives; `k8s-application`, `k8s-ingress`, `k8s-ingress-app`,
`k8s-events` and `k8s-delete` apply, read and delete run-scoped Application
custom resources and Ingresses in the namespace of the Kubernetes operator
examples, and `k8s-ray-pin` reads the CA pin an in-cluster ray pod was given
(area `kubernetes`, capability `kubernetes-operator`: the end-to-end
job runs `deploy/ci/k3d-operator.sh` with `OPERATOR_FOR_TOUR=1`, which leaves
the operator and `deploy/kubernetes/operator` installed for the tour, and
removes them with `k3d-operator.sh down` after it); `run-end` removes rays a
run left behind and the run's Ingresses and Applications of that namespace,
removes the data plane replicas the tour added and restores the replica
count (called by the teardown, which also starts the recording store). A data plane
replica removed without a replacement stays listed as down until
ReplicaRetention (15 minutes); the hook records each removed replica in
the state directory (`removed-replicas`), and `connectivity.dashboard`
tolerates and logs exactly those for that long, so that a re-run or a
`--grep` soon after passes. The secrets also hold `remote_target`, the account of the
sample remote-access targets (capability `target-account`); the features
that type it run without a Playwright trace. Set
`TOUR_KIT=0` to install without the kit.

The accounts come from the k3d install (`deploy/ci/k3d-install.sh`):
`bin/keycloak-accounts.py` creates one account per tour role (`system-admin`,
`policy-admin`, `auditor`, `access-approver`, `user-allowed`, `user-denied`,
`user-totp`) in realm `zeroray-dev` with a random password and a TOTP
credential generated at install time, except `user-allowed`: it gets the
realm role `zeroray-security-key` instead of TOTP (`--security-key`), so its
first sign-in registers a security key with Chrome's virtual authenticator
(the realm's setup subflow for that role records amr `hwk`), which the tour
keeps in its state directory; the profile therefore declares
`webauthn-user`. For Firefox and WebKit, which have no virtual
authenticator, the script adds its TOTP twin `tour-allowed-totp` (also in
`engineering`) as `user-allowed@firefox` and `user-allowed@webkit`. The
script writes the accounts only to
`tour-secrets.json` (mode 0600) next to the e2e settings, which point to it
with `UXT_SECRETS_FILE`. The same file holds `keycloak_admin`: the realm user
`tour-keycloak-admin`, which holds only the realm-management roles
`manage-users`, `view-users`, `query-users` and `query-groups` and no second
factor; `framework/keycloak.ts` signs it in with a password grant on the
realm's `admin-cli` client (administration of the test identity provider,
never a sign-in of a test account) to create the run-scoped groups and
accounts of `login.groups-refresh` and `login.first-sign-in-second-factor`.
Its requests go through Node's HTTP client, so neither the credential nor
the token reaches a trace. Treat it as being as strong as a System
Administrator: `manage-users` can reset any realm user's password or second
factor and change group membership, and groups map to admin roles. It exists
only in the disposable k3d realm and only in the 0600 secrets file. The
password grant works because the k3d profile keeps the realm file's flows
(`keycloak.bundled.secondFactor: realm`); the chart's `webauthn` and `totp`
modes deny password grants, so such an installation needs another
`keycloak_admin` (issue #158). The profile declares `long-running`, so
`access-requests.expiry` waits for its 15-minute grant to end in every run
(about 17 minutes of the job). Each admin role has a realm group of its own
(`tour-system-admins`, `tour-policy-admins`, `tour-auditors`,
`tour-access-approvers`) that the install maps to exactly that role;
`user-allowed` and `user-totp` are in `engineering`, `user-denied` in
`contractors`. The install also generates the installation's break-glass
account (`test/e2e/cmd/tourbreakglass`: a random password, its Argon2id
hash and a TOTP seed), hands the hash and seed to the control plane through
the Secret `zeroray-tour-break-glass` and `controlplane.extraEnv`, and
writes the password and seed to `break_glass` in the secrets file. The
setting `break_glass.enabled` stays off: `login.break-glass` turns it on for
its own run and restores it. Nothing of this is committed, and the
passwords and seeds never reach the job log. To run the tour against a local k3d install:

```sh
E2E_ENV_FILE=/tmp/e2e/e2e.env KEEP_CLUSTER=1 deploy/ci/k3d-install.sh
E2E_ENV_FILE=/tmp/e2e/e2e.env OPERATOR_FOR_TOUR=1 deploy/ci/k3d-operator.sh   # area kubernetes
set -a; . /tmp/e2e/e2e.env; set +a
(cd test/e2e/tour && npm run tour -- run --profile k3d --level full)
E2E_ENV_FILE=/tmp/e2e/e2e.env deploy/ci/k3d-operator.sh down
```

## Profiles

A profile (`schema/profile.schema.json`, template `profiles/example.yaml`)
holds no secrets:

| Field | Meaning |
| --- | --- |
| `name`, `kind` | Identifier and type (`play`, `single-node`, `k8s`, `k3d`, `dev`, `other`) |
| `extends` | Another profile under `profiles/` to start from: each top-level field this profile sets replaces the base's (no deep merge). One level only. `k3d-browsers` extends `k3d` |
| `portal_url`, `admin_url`, `idp_issuer`, `idp_name` | Where the installation and its identity provider are |
| `mutable` | Whether level full may create and delete run-scoped data |
| `tls_insecure`, `ca_file`, `resolve` | Self-signed installs, a private CA bundle, host overrides for Chromium |
| `capabilities` | What the installation offers beyond the basics, for example `app-routing` (new application hostnames reach the data plane), `recording`, `multiple-idps`, `kit-ray` (the kit hook also runs ray containers on the runner), `remote-targets`, `single-node-front` (an installation by the single-node installer, with its front and realm), `kubernetes-operator` (the Kubernetes operator runs with the Ingress adapter and the examples of `deploy/kubernetes/operator`; with the kit hook, its `k8s-*` commands apply run-scoped custom resources and Ingresses) |
| `existing_apps` | Applications the test accounts may use, with the text an HTTP application's first page shows and a remote application's recording mode; `kit: echo` marks the tour kit's echo target |
| `siem_sink`, `webhook_stub` | URLs of the control API of read-back stubs (the tour kit services), or `none` |
| `acme_directory`, `acme_domain` | Capability `acme`: an ACME directory URL as the control plane reaches it, and the domain under which run-scoped host names reach the data plane from that ACME server (TLS-ALPN-01), or `none` |
| `kit_cmd` | Kit hook (capability `kit-hook`): a shell command, run from `test/e2e/tour`, that takes a subcommand such as `recording-storage stop` for changes no API offers (`kit/k3d-hook.sh`), or `none` |
| `expect_capabilities` | Capabilities the probe must find; a missing one fails the run instead of leaving features not run |
| `expect_run`, `allow_not_run` | Not-run guard: with `expect_run: true` an active feature that is not run fails the run, unless `allow_not_run` maps its ID to a reason |
| `scope` | The active features this profile is for; empty means the whole catalogue. A run selects only these, and the gates treat the scope as the whole catalogue (a scoped run is not narrowed) |
| `runs_elsewhere` | Active features another profile runs instead, mapped to that profile's name; the gates of this profile leave them out. The named profile must list them in its `scope` and have `expect_run` (checked by the tour-coverage guard) |
| `prometheus_url`, `grafana_url` | Capability `prometheus-operator`: the Prometheus run by the Prometheus Operator that scrapes the installation, and a Grafana with its dashboard sidecar that allows anonymous viewing, as the tour reaches them, or `none`; the probe requires both to answer |
| `browsers` | Default browser projects |
| `expect_version` | Version the installation must report, empty for any |

## Secrets

```yaml
accounts:
  system-admin: { username: alice, password: "..." }
  policy-admin: { username: paula, password: "..." }
  auditor:      { username: audrey, password: "..." }
  user-allowed: { username: bob, password: "..." }     # in the existing apps' policy group
  user-denied:  { username: carol, password: "..." }   # outside it
  user-totp:    { username: tom, password: "...", totp_seed: "..." }
  access-approver: { username: anna, password: "..." }  # only Access Approver; for the time-limited access features
  user-allowed@firefox: { username: bob-totp, password: "...", totp_seed: "..." }
# keycloak_admin: { username: ..., password: ..., realm: master }   # enables keycloak-admin features (users and groups of the issuer's realm)
# break_glass: { username: ..., password: ..., totp_seed: ... }      # enables break-glass features
# remote_target: { username: ..., password: ... }                     # account on the existing remote apps' targets (target-account)
```

A feature whose role has no account is not run. Every secret value is
masked in errors, logs and reports.

## Adding a scenario

Every new user-visible feature gets a catalogue entry and, once it can run,
a spec. The tour-coverage guard (CI job `tour-coverage`, also part of
`make test`) fails a pull request when:

- an Admin API operation (`web/admin/src/generated/operations.ts`), an admin
  page (`web/admin/src/nav.ts`) or a portal route (`web/portal/src/App.tsx`)
  is not in any feature's `covers`;
- a V1 requirement of the specification is in no feature and not in
  `catalogue/excluded.yaml`;
- an entry does not match the schema, names an unknown requirement, an
  active feature has no spec or a spec has no entry, or a quarantine has
  expired.

Generated features (`generated: true`, the RBAC and navigation matrices)
never count as coverage.

1. **Write the entry** in the area's `catalogue/<area>.yaml`:

   ```yaml
   - id: http-publishing.allowed-user-opens-app
     title: An allowed user finds an HTTP application in the launcher and opens it
     requirements: [FR-ACC-02, FR-ACC-04]
     status: active            # planned while it cannot run; quarantined with until + issue
     level: smoke              # smoke reads only; full may create run-scoped data
     roles: [user-allowed]
     needs: [existing-http-app]
     covers:
       portal_routes: [/, /launch/:id]
     steps:
       - The allowed user opens the portal launcher.
       - The user opens the application from its tile.
     expect:
       - The application is listed in the launcher and in the portal API.
     spec: scenarios/http-publishing/allowed-user-opens-app.spec.ts
   ```

   Steps and expectations are what a user does and sees, in plain
   language; the report prints them. A feature that the tour cannot run
   yet stays `status: planned` with a `note` saying what it needs.
   `matrix: { role: [...] }` or `data: data/<file>.yaml` turn one entry into
   one test per value or row. A role that only some paths of a feature use
   (for example the System Administrator who adds a second identity
   provider in `login.provider-choice` only when there is one) goes under
   `optional_roles` as well as `roles`: a missing account for it does not
   skip the feature, and the path that needs it ends not run.

2. **Write the spec** with one `step()` per catalogue step, in order, then
   `step('expect', ...)`:

   ```ts
   import { expect, feature } from '../../framework';

   feature('http-publishing.allowed-user-opens-app', async ({ user, apps, step }) => {
     const app = apps('http')[0]!;
     const u = await user('user-allowed');
     await step(1, () => u.ui.launcher());
     await step(2, () => u.ui.tile(app.name).click());
     await step('expect', async () => {
       expect((await u.api.applications()).map((a) => a.name)).toContain(app.name);
     });
   });
   ```

   The context gives `admin(role)` and `user(role)` (signed-in page, UI
   helpers and API client), `userAccount(account)` for an account the
   feature created itself (`framework/keycloak.ts`), `anonymous()`, `apps(protocol)`, `name(suffix)`
   for run-scoped names, `cleanup(label, fn)` for everything the feature
   creates, `notRun(reason)` for a missing precondition found at run time,
   `variant` and `case` for matrix and data rows. Use `data-testid`
   selectors and the API for checks; never hard-code an installation.

3. Run `go run ./test/e2e/cmd/tourcoverage` and `npm run typecheck`, then the
   feature against a test installation with `--only <id>`.

A failing feature that cannot be fixed at once may be quarantined
(`status: quarantined`, `until: <date>`, `issue: <n>`); the guard fails
after the date.
