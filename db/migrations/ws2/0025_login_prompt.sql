-- WS2 forced re-authentication on /auth/start (FR-IDN-04, #90, ADR-0065).
--
-- prompt_login is true for a login transaction started with
-- StartLoginRequest.prompt "login". CompleteLogin then requires the ID
-- token's auth_time to be no earlier than created_at (the transaction's
-- start time) minus 30 seconds of clock skew, and ends the previous portal
-- session once the new one is committed. Existing rows are ordinary logins.
--
-- The runtime role already has full DML on login_transactions (0007).
ALTER TABLE login_transactions
    ADD COLUMN prompt_login boolean NOT NULL DEFAULT false;
