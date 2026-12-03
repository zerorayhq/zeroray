# Temporary grants

An approved access request creates a temporary grant: the user may use the application from the approval until the end of the grant. Active grants that end soonest come first.

- While a grant is active, the **Temporary access** rule of the application's policy is true for that user. The grant never overrides the other rules of the policy.
- **Revoke** ends a grant at once. Enter a reason; it is written to the audit log. Sessions that depend on the grant close within 10 seconds; access the user has anyway stays. The reason may have at most 500 characters.
- A grant ends on its own at its end time. Grants cannot be extended; the user files a new request instead.
- Policy Administrators and Access Approvers can revoke grants. System Administrators and Auditors can only view them.
