# SIEM-Export

Audit-Einträge werden per Syslog an Ihr System für Sicherheitsinformationen und Ereignismanagement weitergeleitet.

- Wählen Sie das Format: CEF oder ein strukturiertes Schlüssel-Wert-Format.
- Verwenden Sie nach Möglichkeit TCP mit TLS; UDP ist verfügbar, kann aber Nachrichten verlieren.
- Die Zustellung erfolgt mindestens einmal: Nach einem Ausfall setzt der Export dort fort, wo er unterbrochen wurde.
