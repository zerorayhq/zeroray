-- WS11 ACME certificate source (issue #114, specification sections 5.11 and
-- 5.14, FR-CRT-01, FR-CRT-02, ADR-0045).

-- acme_accounts: one account per ACME directory and contact address. The
-- account key is a software ECDSA P-256 key (not a CA, master or grant key,
-- so section 5.14 allows it) sealed with the envelope master key under the
-- associated data "acme_accounts/<id>/key" (NFR-SEC-04).
CREATE TABLE acme_accounts (
    id            uuid PRIMARY KEY,
    directory_url text        NOT NULL,
    email         text        NOT NULL DEFAULT '',
    account_url   text        NOT NULL,
    key_sealed    bytea       NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (directory_url, email)
);
COMMENT ON TABLE acme_accounts IS 'WS11: ACME accounts; account keys sealed under the master key.';

-- Scheduling state of ACME certificates. renew_requested_at is set when an
-- administrator asks for a renewal or changes host names or ACME settings and
-- cleared on success; next_attempt_at holds the back-off after a failure;
-- lease_until lets exactly one control plane replica run an order at a time.
ALTER TABLE certificates
    ADD COLUMN acme_renew_requested_at timestamptz,
    ADD COLUMN acme_next_attempt_at    timestamptz,
    ADD COLUMN acme_lease_until        timestamptz,
    ADD COLUMN acme_failures           integer NOT NULL DEFAULT 0 CHECK (acme_failures >= 0);

-- Runtime privileges (ADR-0006). Accounts are kept for reuse and never
-- deleted by the control plane.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT ON acme_accounts TO zeroray_app;
    END IF;
END
$$;
