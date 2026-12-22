# Applications

An application is an internal web or remote-desktop target that users reach through the gateway.

- **System Administrators** define where an application points: address, protocol and ray group.
- **Policy Administrators** assign the policy that decides who may use it.
- An application without an allowing policy is unreachable and invisible to users (default deny).
- For RDP, VNC, SSH and telnet you can set the recording mode: off, on or required. In mode *required* a session that cannot be recorded does not start.

Changing the target host clears stored application credentials.

An entry marked **Managed by** *tool* is kept in step by that tool, for example the Kubernetes operator; the tool's reference is shown next to it. Make lasting changes in the tool: its next sync overwrites changes made here, so the admin UI asks for confirmation before it saves or deletes such an entry. A marker whose tool no longer exists can be cleared or handed over to another tool only through the Admin API, not in the admin UI.

For the Kubernetes operator the reference is *instance*/*namespace*/*kind*/*name* of the custom resource that declares the entry (the namespace is empty for a ClusterAccessPolicy), and the notice on the detail page names that custom resource; for the OpenTofu provider it is the `managed_by_id` of its configuration.
