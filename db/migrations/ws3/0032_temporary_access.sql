-- WS3 time-limited access with an approval workflow (priority L, FR-POL-08
-- to FR-POL-10, FR-ADM-05, FR-AUD-05; ADR-0069 "Data model sketch"). Only
-- WS3 writes these tables; there are no foreign keys to other workstreams'
-- tables (users, sessions and applications are referenced by ID only).
-- Depends on WS2's migration 0031 (users.person_key), which the access
-- request service reads.
--
-- access_requests: requests that portal users file and approvers decide.
-- The requester's identity (IdP, subject, display name, email, group IDs)
-- and the application name are snapshots taken when the request is
-- created: the name is shown after the application is deleted, and the
-- group IDs let the approving transaction re-check that the policy still
-- offers the request to the requester (ADR-0069 decision 3) without a
-- session. Only status 'pending' changes; reads report a pending request
-- past decision_deadline as expired, and the request expiry job records it.
CREATE TABLE access_requests (
    id                   uuid PRIMARY KEY,
    user_id              uuid NOT NULL,
    user_idp_id          uuid NOT NULL,
    user_subject         text NOT NULL,
    user_display_name    text NOT NULL DEFAULT '',
    user_email           text NOT NULL DEFAULT '',
    user_groups          text[] NOT NULL DEFAULT '{}',
    session_id           uuid NOT NULL,
    application_id       uuid NOT NULL,
    application_name     text NOT NULL,
    status               text NOT NULL
        CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled', 'expired')),
    requested_duration_s integer NOT NULL
        CHECK (requested_duration_s BETWEEN 900 AND 2592000 AND requested_duration_s % 60 = 0),
    approved_duration_s  integer
        CHECK (approved_duration_s IS NULL OR
               (approved_duration_s BETWEEN 900 AND requested_duration_s AND approved_duration_s % 60 = 0)),
    justification        text NOT NULL CHECK (char_length(justification) BETWEEN 1 AND 1000),
    created_at           timestamptz NOT NULL,
    decision_deadline    timestamptz NOT NULL CHECK (decision_deadline > created_at),
    decided_at           timestamptz,
    decided_by_type      text CHECK (decided_by_type IN ('admin_user', 'api_token')),
    decided_by_id        uuid,
    decided_by_name      text,
    decision_comment     text CHECK (char_length(decision_comment) <= 500),
    version              bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    CHECK ((status = 'pending') = (decided_at IS NULL)),
    CHECK ((status IN ('approved', 'rejected')) = (decided_by_type IS NOT NULL)),
    CHECK ((status = 'approved') = (approved_duration_s IS NOT NULL)),
    -- Only an admin user approves (ADR-0069 decision 5); API tokens may
    -- reject.
    CHECK (status <> 'approved' OR decided_by_type = 'admin_user')
);
-- At most one pending request per user and application (ADR-0069
-- decision 4).
CREATE UNIQUE INDEX access_requests_one_pending ON access_requests (user_id, application_id) WHERE status = 'pending';
CREATE INDEX access_requests_status_created ON access_requests (status, created_at);
CREATE INDEX access_requests_user_created ON access_requests (user_id, created_at);
COMMENT ON TABLE access_requests IS 'Time-limited access requests (ADR-0069); snapshots of the requester and application name for display.';

-- temporary_grants: the grant an approval creates. Its status is derived:
-- revoked when revoked_at is set, otherwise expired when not_after has
-- passed, otherwise active. ended_at is set by revocation and by the grant
-- expiry job, which both lock the row FOR UPDATE; the PDP locks it FOR
-- SHARE in the transaction that records a dependent access grant (ADR-0069
-- decision 7). At most one active grant per user and application is
-- enforced by the approving transaction (row lock on the request plus an
-- advisory transaction lock on user and application), because a partial
-- unique index cannot express a time window.
CREATE TABLE temporary_grants (
    id                uuid PRIMARY KEY,
    access_request_id uuid NOT NULL UNIQUE REFERENCES access_requests (id),
    user_id           uuid NOT NULL,
    application_id    uuid NOT NULL,
    not_before        timestamptz NOT NULL,
    not_after         timestamptz NOT NULL CHECK (not_after > not_before),
    approved_by_type  text NOT NULL CHECK (approved_by_type = 'admin_user'),
    approved_by_id    uuid NOT NULL,
    approved_by_name  text NOT NULL,
    revoked_at        timestamptz,
    revoked_by_type   text CHECK (revoked_by_type IN ('admin_user', 'api_token')),
    revoked_by_id     uuid,
    revoked_by_name   text,
    revoke_reason     text CHECK (char_length(revoke_reason) BETWEEN 1 AND 500),
    ended_at          timestamptz,
    ended_reason      text CHECK (ended_reason IN ('expired', 'revoked')),
    version           bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
    CHECK ((revoked_at IS NULL) = (revoked_by_type IS NULL)),
    CHECK ((ended_at IS NULL) = (ended_reason IS NULL)),
    CHECK ((coalesce(ended_reason, '') = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE INDEX temporary_grants_user_application ON temporary_grants (user_id, application_id, not_after);
CREATE INDEX temporary_grants_open ON temporary_grants (not_after) WHERE ended_at IS NULL;
COMMENT ON TABLE temporary_grants IS 'Temporary grants created by approved access requests (ADR-0069); not IF-5 access grants.';

-- The temporary grant an IF-5 access grant depends on
-- (api/spec/policy-evaluation.md section 4.4): the grant's end revokes
-- exactly these access grants by jti.
ALTER TABLE access_grants ADD COLUMN temporary_grant_id uuid;
CREATE INDEX access_grants_temporary_grant ON access_grants (temporary_grant_id) WHERE temporary_grant_id IS NOT NULL;

-- Sessions that have used a temporary grant, so IF-8 access.grant_use is
-- written once per session and grant (ADR-0069 decision 9).
CREATE TABLE temporary_grant_uses (
    temporary_grant_id uuid NOT NULL REFERENCES temporary_grants (id),
    session_id         uuid NOT NULL,
    used_at            timestamptz NOT NULL,
    PRIMARY KEY (temporary_grant_id, session_id)
);

-- Runtime privileges of zeroray_app (ADR-0006): requests and grants are
-- inserted, never deleted, and only their decision and end columns are
-- updated; uses are inserted. The privileges on access_grants (0011)
-- cover the new column.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zeroray_app') THEN
        GRANT SELECT, INSERT ON access_requests TO zeroray_app;
        GRANT UPDATE (status, approved_duration_s, decided_at, decided_by_type, decided_by_id, decided_by_name,
            decision_comment, version) ON access_requests TO zeroray_app;
        GRANT SELECT, INSERT ON temporary_grants TO zeroray_app;
        GRANT UPDATE (revoked_at, revoked_by_type, revoked_by_id, revoked_by_name, revoke_reason, ended_at,
            ended_reason, version) ON temporary_grants TO zeroray_app;
        GRANT SELECT, INSERT ON temporary_grant_uses TO zeroray_app;
    END IF;
END
$$;
