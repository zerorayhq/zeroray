# System settings

Settings that apply to the whole gateway, such as session lifetimes, the policy re-evaluation interval and retention periods.

- Only System Administrators can change settings.
- If someone else saved the settings while you were editing, you are asked which values to keep.
- **Access request decision timeout** sets how long an access request waits for a decision before it expires (1 hour to 7 days).
- **Approver identity provider** is the identity provider through which administrators must sign in to approve or reject access requests. *Not set* works only while exactly one enabled identity provider allows admin login; as soon as a second one does, nobody can decide until you choose one, so choose it whenever more than one provider is configured. If the chosen provider is disabled or has no admin client, every decision is refused (a warning says so) and no other provider takes its place. The chosen provider cannot be deleted; disabling it is allowed. Revoking temporary grants is not affected.
