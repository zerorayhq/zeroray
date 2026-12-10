-- WS3 webhook verdict cache keyed by request inputs (issues #273 and #274,
-- FR-POL-05, IF-9 webhook.yaml, ADR-0036 amendment of 2026-12-10).
--
-- A cached verdict answered every later decision of the same user at the
-- same endpoint, whatever the application or request context. The cache
-- key now also holds inputs_digest, the SHA-256 of the decision-relevant
-- inputs sent to the external system (user, groups, application, client
-- IP, country, user agent, browser, operating system); the empty digest
-- marks a user-wide deny pushed by user. single_use marks a verdict with
-- ttl 0, which the first decision that reads it deletes.
--
-- Both tables are caches: their rows are dropped rather than migrated. A
-- dropped verdict makes the next decision call the endpoint again; a push
-- that names a decision_id of a call made before this migration answers
-- 404, and the call it answered times out with on_error as usual.

DELETE FROM webhook_verdicts;
DELETE FROM webhook_decisions;

ALTER TABLE webhook_verdicts
    ADD COLUMN inputs_digest text NOT NULL CHECK (inputs_digest = '' OR inputs_digest ~ '^[0-9a-f]{64}$'),
    ADD COLUMN single_use boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT webhook_verdicts_user_wide_deny CHECK (inputs_digest <> '' OR (state = 'deny' AND NOT single_use)),
    ADD CONSTRAINT webhook_verdicts_single_use_verdict CHECK (NOT single_use OR state IN ('allow', 'deny')),
    DROP CONSTRAINT webhook_verdicts_pkey,
    ADD PRIMARY KEY (endpoint_id, idp_id, subject, inputs_digest);
COMMENT ON TABLE webhook_verdicts IS 'Verdict cache per endpoint, user (IdP, subject) and request inputs digest; pending marks a call in flight.';
COMMENT ON COLUMN webhook_verdicts.inputs_digest IS 'SHA-256 (hex) of the decision-relevant call inputs; empty for a user-wide deny pushed by user.';
COMMENT ON COLUMN webhook_verdicts.single_use IS 'ttl 0: the first decision with the same inputs that reads the verdict deletes it.';

ALTER TABLE webhook_decisions
    ADD COLUMN inputs_digest text NOT NULL CHECK (inputs_digest ~ '^[0-9a-f]{64}$');
COMMENT ON COLUMN webhook_decisions.inputs_digest IS 'Inputs digest of the call, so a push by decision_id answers only those inputs.';
