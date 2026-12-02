# Webhook endpoints

A webhook endpoint is an external system that a webhook rule asks for a verdict.

- Define the URL, the timeout and how long a verdict is cached.
- The external system can also push verdict changes; they take effect on active sessions.
- If the endpoint does not answer in time, the rule stays pending and the policy decides without it.
