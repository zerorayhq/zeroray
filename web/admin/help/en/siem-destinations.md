# SIEM export

Audit entries are forwarded to your security information and event management system over syslog.

- Choose the format: CEF or a structured key-value format.
- Use TCP with TLS where possible; UDP is available but can lose messages.
- Delivery is at least once: after an outage the export continues where it stopped.
