# Audit log

Every access attempt, sign-in and administrative change is recorded here.

- Search by class, actor, application, outcome and time range.
- An admin change shows the values before and after; secrets are redacted.
- Entries are hash-chained and cannot be changed or deleted. **Verify chain** checks that no entry was altered or removed.
