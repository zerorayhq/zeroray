# Policies

A policy is a tree of rules combined with **all of** (AND), **any of** (OR) and **not**. Sub-policies are reusable trees that other policies reference.

- Build the tree in the **Tree** view or edit the document directly in the **JSON** view. Invalid trees cannot be saved; the problem is shown next to the node.
- Rule types: user, group, browser, minimum browser version, operating system, date range, weekly time window, country, IP ranges and webhook.
- **Dry run** evaluates the policy for a described user and context and marks which rules were true, false or pending.
- **Versions** keeps earlier revisions so you can compare them.
- Changes reach active sessions within 10 seconds; a session that is no longer allowed ends.

If someone else saved the policy while you were editing, you are asked how to merge the two versions.

- The **Temporary access** rule is true while the user holds an approved temporary grant and lets eligible users request access in the portal. **Maximum duration** limits the request (default 8 hours, at most 720). The dry-run can assume an active grant and shows whether the user could request access.

An entry marked **Managed by** *tool* is kept in step by that tool, for example the Kubernetes operator; the tool's reference is shown next to it. Make lasting changes in the tool: its next sync overwrites changes made here, so the admin UI asks for confirmation before it saves or deletes such an entry. A marker whose tool no longer exists can be cleared or handed over to another tool only through the Admin API, not in the admin UI.

For the Kubernetes operator the reference is *instance*/*namespace*/*kind*/*name* of the custom resource that declares the entry (the namespace is empty for a ClusterAccessPolicy), and the notice on the detail page names that custom resource; for the OpenTofu provider it is the `managed_by_id` of its configuration.
