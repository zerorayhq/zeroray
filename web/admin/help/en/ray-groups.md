# Ray groups

A ray group is a set of rays in the same network segment. Applications are reached through a group, so any healthy ray in it can carry the traffic.

- Put at least two rays in a group for redundancy.
- A group in use by applications cannot be deleted.

An entry marked **Managed by** *tool* is kept in step by that tool, for example the Kubernetes operator; the tool's reference is shown next to it. Make lasting changes in the tool: its next sync overwrites changes made here, so the admin UI asks for confirmation before it saves or deletes such an entry. A marker whose tool no longer exists can be cleared or handed over to another tool only through the Admin API, not in the admin UI.

For the Kubernetes operator the reference is *instance*/*namespace*/*kind*/*name* of the custom resource that declares the entry (the namespace is empty for a ClusterAccessPolicy), and the notice on the detail page names that custom resource; for the OpenTofu provider it is the `managed_by_id` of its configuration.
