# Anwendungen

Eine Anwendung ist ein internes Web- oder Fernzugriffsziel, das Benutzer über das Gateway erreichen.

- Die Rolle **Systemadministrator** legt fest, wohin eine Anwendung zeigt: Adresse, Protokoll und Ray-Gruppe.
- Die Rolle **Richtlinienadministrator** weist die Richtlinie zu, die entscheidet, wer sie nutzen darf.
- Eine Anwendung ohne erlaubende Richtlinie ist für Benutzer unerreichbar und unsichtbar (standardmäßig verweigert).
- Für RDP, VNC, SSH und Telnet legen Sie den Aufzeichnungsmodus fest: aus, ein oder erforderlich. Im Modus *erforderlich* startet eine Sitzung nicht, wenn sie nicht aufgezeichnet werden kann.

Eine Änderung des Zielhosts löscht gespeicherte Anmeldedaten der Anwendung.
