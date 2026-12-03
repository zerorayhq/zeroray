# Audit log

Every access attempt, sign-in and administrative change is recorded here.

- Search by class, actor, application, outcome and time range.
- An admin change shows the values before and after; secrets are redacted.
- Entries are hash-chained and cannot be changed or deleted. **Verify chain** checks that no entry was altered or removed.
- For Auditors and System Administrators, an entry of a recorded session links to its recording: **Open recording** starts the player at the moment of the entry. The filters are part of the page address, so a filtered log can be bookmarked or shared.
