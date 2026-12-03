# Zugriffsanfragen

Portalbenutzer können befristeten Zugriff auf eine Anwendung anfragen, deren Richtlinie eine Regel **Befristeter Zugriff** enthält. Jede Anfrage nennt eine Dauer und eine Begründung.

- Die Liste zeigt zuerst die offenen Anfragen; die mit der frühesten Entscheidungsfrist steht oben. Die gesamte Warteschlange wird vor dem Sortieren geladen, bis zu 1.000 Anfragen; warten mehr, weist ein Hinweis darauf hin, dass die Liste unvollständig ist; grenzen Sie sie dann mit den Filtern ein. Bei einem anderen Status stehen die neuesten Anfragen oben. Das Abzeichen in der Navigation zeigt, wie viele Anfragen warten.
- **Genehmigen** gewährt ab sofort Zugriff für die beantragte Dauer. Sie können sie kürzen (mindestens 15 Minuten), aber nie verlängern. Alle anderen Regeln der Richtlinie, etwa ein zweiter Faktor oder ein Zeitfenster, gelten beim Öffnen der Anwendung weiterhin.
- **Ablehnen** beendet die Anfrage. Ein optionaler Kommentar wird dem Benutzer im Portal angezeigt.
- Niemand entscheidet über die eigene Anfrage, auch nicht unter einer anderen Anmeldung: Bei Ihren eigenen Anfragen fehlen die Schaltflächen. Ein Administrator, dessen Anmeldung keine Personenkennung liefert, kann nicht entscheiden.
- Eine Anfrage, über die niemand entscheidet, läuft zu ihrer Frist ab (Systemeinstellungen).
- Kommentare und Begründungen werden ins Audit-Log geschrieben und an das SIEM exportiert; geben Sie keine Geheimnisse ein.
- Richtlinienadministratoren und Zugriffsgenehmiger entscheiden Anfragen. Systemadministratoren und Auditoren können sie nur ansehen.
