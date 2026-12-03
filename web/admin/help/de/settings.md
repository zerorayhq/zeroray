# Systemeinstellungen

Einstellungen, die für das gesamte Gateway gelten, etwa Sitzungsdauern, das Intervall der Richtlinienneubewertung und Aufbewahrungsfristen.

- Nur die Rolle Systemadministrator kann Einstellungen ändern.
- Hat jemand anderes die Einstellungen während Ihrer Bearbeitung gespeichert, werden Sie gefragt, welche Werte erhalten bleiben sollen.
- **Entscheidungsfrist für Zugriffsanfragen** legt fest, wie lange eine Zugriffsanfrage auf eine Entscheidung wartet, bevor sie abläuft (1 Stunde bis 7 Tage).
- **Identitätsanbieter für Genehmiger** ist der Identitätsanbieter, über den sich Administratoren anmelden müssen, um Zugriffsanfragen zu genehmigen oder abzulehnen. *Nicht festgelegt* funktioniert nur, solange genau ein aktivierter Identitätsanbieter die Administratoranmeldung erlaubt; sobald ein zweiter es tut, kann niemand entscheiden, bis Sie einen wählen. Wählen Sie ihn daher, sobald mehr als ein Anbieter eingerichtet ist. Ist der gewählte Anbieter deaktiviert oder hat er keinen Client für Administratoren, wird jede Entscheidung verweigert (ein Warnhinweis sagt es), und kein anderer Anbieter tritt an seine Stelle. Der gewählte Anbieter kann nicht gelöscht, wohl aber deaktiviert werden. Das Widerrufen befristeter Freigaben ist nicht betroffen.
