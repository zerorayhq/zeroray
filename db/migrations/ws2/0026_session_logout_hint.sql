-- WS2: the Microsoft Entra ID login_hint claim of a portal session, an
-- opaque value that logout sends as logout_hint so that Entra ID does not
-- ask which account to sign out (FR-IDN-06, issue #192, ADR-0062). It is
-- not a token; the ID token itself is still never stored (ADR-0018
-- decision 5). Empty for other providers and admin sessions. The runtime
-- role's table-level privileges on sessions (0007) cover the new column.
ALTER TABLE sessions ADD COLUMN logout_hint text NOT NULL DEFAULT '';
