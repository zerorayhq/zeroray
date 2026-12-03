# Access requests

Portal users can ask for time-limited access to an application whose policy contains a **Temporary access** rule. Each request names a duration and a justification.

- The list opens with the pending requests; the one whose decision deadline comes first is at the top. The whole pending queue is loaded before it is sorted, up to 1,000 requests; if more wait, a notice says the list is incomplete; narrow it with the filters. With another status the newest requests come first. The badge in the navigation shows how many requests wait.
- **Approve** grants access from now for the requested duration. You may shorten it (at least 15 minutes), never lengthen it. Every other rule of the policy, such as a second factor or a time window, still applies when the user opens the application.
- **Reject** ends the request. An optional comment is shown to the user in the portal.
- Nobody decides their own request, also not under another login: the buttons are missing on your own requests. An administrator whose sign-in carries no person identifier cannot decide requests.
- Approvals and rejections by administrators come only from one identity provider, the **approver identity provider** (System settings). When a notice above the list says that you cannot decide requests, it gives the reason: no approver identity provider can be determined (more than one provider allows admin login and none is chosen, or the chosen one is disabled or has no admin client), you signed in through another provider (sign in through the approver identity provider; its name is shown when your role may read identity providers), or your sign-in carries no person identifier. The decision buttons are then missing on every request.
- A request that nobody decides expires at its deadline (System settings).
- Comments and justifications are written to the audit log and exported to the SIEM; do not enter secrets.
- Policy Administrators and Access Approvers decide requests. System Administrators and Auditors can only view them.
