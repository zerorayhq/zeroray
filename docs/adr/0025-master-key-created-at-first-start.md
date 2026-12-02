# ADR-0025: The control plane creates the PKCS#11 master key at the first start

- **Status:** accepted
- **Date:** 2026-11-23
- **Workstream:** WS1
- **Issue:** #30

## Context

With `key_provider.type: pkcs11`, the envelope master key (ADR-0006 decision 6) has had to exist in the token
before the control plane started. Section 5.11 says that the internal CA is created at install time inside the
token. The specification does not say which component creates the master key, and the k3d and demo profiles
need to start from an empty SoftHSM2 token without a separate initialization step (issue #38).

If the key is created every time its label is missing, a wrong token label, a replaced token or a
re-initialized token volume makes the control plane mint a new master key without notice. Values sealed
earlier then cannot be read, and new values are sealed under a different key. Two replicas that start at the
same time against a shared token could also each create a key with the same label.

## Decision

1. At startup the control plane takes the PostgreSQL advisory lock `pkcs11-master-key`
   (`jobs.LockKey`) on a dedicated connection. This serializes the decision across replicas.
2. While the installation has no master key marker, the control plane creates the master key when its label
   is missing. The marker is the WS1 `settings` row `pkcs11_master_key`, holding the key label. The control
   plane writes it right after its migrations at every start, before anything can be sealed. Before WS1's
   migrations have run there is no settings table and therefore no marker. The check uses only WS1's own
   table, so other workstreams' schemas stay theirs (section 7.1).
3. Once the marker exists, a missing master key is an error. The control plane does not start, and the
   message names the key label and points to `key_provider.pkcs11`.
4. Without a database URL the key must already exist, as before.
5. The token must be persistent and shared: the SoftHSM2 token volume, or the HSM, outlives control plane
   restarts, and every replica uses the same token. The advisory lock serializes the decision, not the token
   contents, so replicas with separate tokens would each create their own key.
6. Installations started before this decision have no marker. Nothing was installed before M1, so no
   migration backfills it.

## Consequences

- A fresh installation needs no step to create the key, and the chart renders no initialization job.
- A misconfigured or lost token stops the control plane at startup instead of splitting sealed data across
  two master keys.
- Recovering a lost token means restoring it from backup. Deleting the marker to force a new key leaves every
  sealed value unreadable, so it is a deliberate re-installation.
