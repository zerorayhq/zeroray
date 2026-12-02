# Policies

A policy is a tree of rules combined with **all of** (AND), **any of** (OR) and **not**. Sub-policies are reusable trees that other policies reference.

- Build the tree in the **Tree** view or edit the document directly in the **JSON** view. Invalid trees cannot be saved; the problem is shown next to the node.
- Rule types: user, group, browser, minimum browser version, operating system, date range, weekly time window, country, IP ranges and webhook.
- **Dry run** evaluates the policy for a described user and context and marks which rules were true, false or pending.
- **Versions** keeps earlier revisions so you can compare them.
- Changes reach active sessions within 10 seconds; a session that is no longer allowed ends.

If someone else saved the policy while you were editing, you are asked how to merge the two versions.
