-- WS3 adopts the issue #51 contracts: WS11 owns and rotates the grant signer
-- key and signs grants (contracts.GrantSigner, GrantKeySource), and WS2
-- provides session token hashes (contracts.SessionReader). The policy
-- engine's own key table and token-hash table are no longer used
-- (ADR-0019, revision of 2026-11-23).

DROP TABLE grant_keys;
DROP TABLE policy_session_tokens;
