# Identity providers

Users and administrators sign in through OpenID Connect identity providers.

- Enter the issuer, the client ID and the client secret registered at the provider. Secrets are stored encrypted and never shown again.
- Group claims map users to groups used in policies and to admin roles.
- Disable a provider to stop new sign-ins through it; existing sessions end at their next check.
- **Person identifier claim** (Keycloak only) names a claim that identifies the same person in the portal client and the admin client, so nobody can approve their own access request under another login. Microsoft Entra ID always uses the tenant and object ID and needs the `profile` scope.
