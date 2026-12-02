# Export do SIEM

Auditní záznamy se přeposílají do vašeho systému pro správu bezpečnostních informací a událostí přes syslog.

- Vyberte formát: CEF nebo strukturovaný formát klíč–hodnota.
- Kde je to možné, použijte TCP s TLS; UDP je k dispozici, ale může zprávy ztrácet.
- Doručení je alespoň jednou: po výpadku export pokračuje tam, kde přestal.
