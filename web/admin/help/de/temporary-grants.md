# Befristete Freigaben

Eine genehmigte Zugriffsanfrage erzeugt eine befristete Freigabe: Der Benutzer darf die Anwendung von der Genehmigung bis zum Ende der Freigabe nutzen. Aktive Freigaben, die am frühesten enden, stehen oben.

- Solange eine Freigabe aktiv ist, ist die Regel **Befristeter Zugriff** der Richtlinie der Anwendung für diesen Benutzer wahr. Die Freigabe setzt die anderen Regeln der Richtlinie nie außer Kraft.
- **Widerrufen** beendet eine Freigabe sofort. Geben Sie einen Grund an; er wird ins Audit-Log geschrieben. Davon abhängige Sitzungen werden innerhalb von 10 Sekunden geschlossen; Zugriff, den der Benutzer ohnehin hat, bleibt. Der Grund darf höchstens 500 Zeichen haben.
- Eine Freigabe endet von selbst zu ihrem Endzeitpunkt. Freigaben lassen sich nicht verlängern; der Benutzer stellt stattdessen eine neue Anfrage.
- Richtlinienadministratoren und Zugriffsgenehmiger können Freigaben widerrufen. Systemadministratoren und Auditoren können sie nur ansehen.
