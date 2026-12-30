# ADR-0092: Sign over a pool of PKCS#11 sessions

- **Status:** proposed
- **Date:** 2026-12-30
- **Workstream:** WS11 (PKI key store), with WS10 and WS9 (pool and group commit metrics)
- **Issue:** #409 (three-node load test of #264)
- **Related:** ADR-0014 (PKI storage and key lifecycle), ADR-0082 (network HSM), ADR-0089 decision 5 (audit group commit)

## Context

The fourth three-node run of #409 met the policy decision p95 of NFR-PERF-03 (10 ms) in steady state, but not
in the start burst, when about 350 decisions per second arrive for four seconds. In the burst the `sign` phase
of `zeroray_controlplane_policy_decision_phase_duration_seconds` (ADR-0090) had a p95 of 18.9 ms against a
median of 0.41 ms and a steady-state p95 of 0.94 ms.

`PKCS11KeyStore` held one logged-in PKCS#11 session, serialized by a mutex that every `Sign` took, so all grant
signatures of a control plane replica ran one after another however many CPUs it had. A queue of signatures
behind one mutex matches that tail. The same run could not say how much of the `persist` phase (p95 78.6 ms)
was waiting for a database connection or for the audit group commit (ADR-0089 decision 5), because neither had
metrics.

The PKCS#11 login state belongs to the application and the token, not to a session: a session opened after
`C_Login` of another session of the same process is logged in, and `C_Login` on it returns
`CKR_USER_ALREADY_LOGGED_IN`. The binding initializes the library with `CKF_OS_LOCKING_OK`, so calls on
different sessions may run in parallel threads. A session's state (an active `C_SignInit` or `C_FindObjects`)
must not be shared between calls.

## Decision

1. **Session pool.** `PKCS11KeyStore` runs every token call on a session borrowed from a pool. The pool opens
   sessions on demand, up to a size, keeps returned sessions idle, and makes callers wait when all are lent.
   Signatures no longer take the store's mutex, so up to that many run in parallel. Key management (generate,
   look up, destroy, the master key retirement of ADR-0046) stays serialized among itself by the mutex, so a
   label check and the key creation that follows it remain atomic; it borrows a session like a signature and
   never blocks one. The separate management session was dropped: one pool is simpler, and a reset token
   invalidates every session alike.
2. **Size.** The default is `GOMAXPROCS`, bounded to 2..8 (`DefaultPKCS11Sessions`). SoftHSM2 signs on the
   CPU, so more sessions than CPUs add nothing; at least two keep one slow call from stalling every other. The
   upper bound of 8 keeps a replica's share of a network HSM partition's session limit (ADR-0082) small: a
   remote module charges one network round trip per call, where more sessions would help, but partitions often
   allow few sessions per client. Sessions are opened lazily, so an idle installation holds one.
   `NewPKCS11KeyStoreWithOptions` takes another size; it is not yet a configuration key, because that changes
   `envelope.PKCS11Config`, the chart and the configuration reference, which other workstreams own. Until an
   installation needs it, the code default applies.
3. **Opening and login.** Each new session logs in with the configured PIN; `CKR_USER_ALREADY_LOGGED_IN`
   counts as success. After the token rejected the PIN (`CKR_PIN_INCORRECT`, `_LOCKED`, `_EXPIRED`,
   `_INVALID`, `_LEN_RANGE`) the store never tries to log in again, so retries cannot use up a hardware HSM's
   PIN retry counter (as the envelope provider, #145). The PIN stays in memory until `Close`, as in the
   envelope provider. Sessions are opened one at a time. A failed open (for example `CKR_SESSION_COUNT`,
   or an unreachable network HSM) starts a backoff of 1 s that doubles up to 1 min, like the envelope
   provider's reopen backoff (#145), and a successful open resets it. While the backoff runs the pool opens
   nothing: callers wait for a lent session if one is open, and otherwise fail at once with the last error. So
   a burst against a token that refuses more sessions never repeats `C_OpenSession` in a loop, and an
   unreachable HSM makes decisions fail fast instead of queueing behind network timeouts. An open that hangs
   for more than a minute lets the next caller try a second one. A handle that is returned twice is kept
   once, so a stale holder cannot make the pool lend one session twice.
4. **Recovery.** A call that fails with `CKR_SESSION_HANDLE_INVALID`, `CKR_SESSION_CLOSED`,
   `CKR_DEVICE_REMOVED`, `CKR_DEVICE_ERROR`, `CKR_TOKEN_NOT_PRESENT` or `CKR_USER_NOT_LOGGED_IN` closes its
   session and every idle one, which a token reset or removal has invalidated too, and read-only calls
   (signing, key lookup, attribute reads) run once more on a fresh, logged-in session. Calls that change the
   token (generate, destroy) do not retry, because their effect after such a fault is unknown; the next call
   gets a fresh session. A signer whose key handle the token no longer knows (`CKR_KEY_HANDLE_INVALID`,
   `CKR_OBJECT_HANDLE_INVALID`, after a reset) looks the key up again by label. A token that stays away fails
   each call after one retry, never forever: the first call after the open backoff of decision 3 tries again,
   so after a token outage calls that need a new session can fail for up to one backoff wait (at most 1 min)
   after the token is back.
5. **Close.** `Close` refuses new loans, closes idle sessions and waits until every lent session is back
   before it finalizes the module (only when this store initialized it; the envelope provider shares the
   process-wide library state and is closed last, as before).
6. **Metrics (#409, additive contract change of `api/spec/observability.md` section 3.4).** The control plane
   exposes its database pool at scrape time from `pgxpool.Stat` (`zeroray_controlplane_db_pool_*`: acquires,
   acquire time, empty acquires and their wait, canceled acquires, acquired, idle, constructing, open and
   maximum connections) and the audit group commit as histograms: events per group
   (`audit_group_commit_events`, with a new count bucket set in section 3.3), the queue wait of each append
   until its group starts and the time of a group transaction. The next load run can then split the `persist`
   tail into pool wait, queue wait and commit.

## Consequences

- Grant signatures of one replica run in parallel up to the pool size; tests with requirement IDs NFR-PERF-03
  and FR-CRT-04 in `internal/controlplane/pki` check the overlap against SoftHSM2 and that a closed session is
  replaced and logged in again.
- A replica holds up to 8 sessions of the token instead of 1, plus the envelope provider's one.
- A configuration key for the pool size (`key_provider.pkcs11.sessions`) is left to a follow-up issue if a
  network HSM needs a smaller value.
