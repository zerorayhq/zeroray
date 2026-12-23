# Entra ID fixture

Synthetic responses in the shape Microsoft Entra ID (v2.0 endpoint) and Microsoft Graph return for a user
whose group memberships exceed the token limit (group overage). All identifiers are made up; no tenant,
user or token of a real organization is included. `{{issuer}}`, `{{client_id}}` and `{{graph}}` are
replaced by the test servers at run time.

- `id_token_overage.json`: ID token claims with `_claim_names.groups` and `_claim_sources` instead of a
  `groups` claim.
- `graph_page1.json`, `graph_page2.json`: two pages of
  `GET /v1.0/me/transitiveMemberOf/microsoft.graph.group?$select=id`.
- `graph_after_removal.json`: the same call after the user was removed from two groups.

The manual protocol against a real tenant is in `docs/testing/manual-protocols.md`.
