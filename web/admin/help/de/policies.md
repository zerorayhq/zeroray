# Richtlinien

Eine Richtlinie ist ein Baum aus Regeln, verknüpft mit **alle** (UND), **eine von** (ODER) und **nicht**. Teilrichtlinien sind wiederverwendbare Bäume, auf die andere Richtlinien verweisen.

- Bauen Sie den Baum in der Ansicht **Baum** auf oder bearbeiten Sie das Dokument direkt in der Ansicht **JSON**. Ungültige Bäume können nicht gespeichert werden; der Fehler wird am betroffenen Knoten angezeigt.
- Regeltypen: Benutzer, Gruppe, Browser, Mindestversion des Browsers, Betriebssystem, Datumsbereich, wöchentliches Zeitfenster, Land, IP-Bereiche und Webhook.
- Der **Probelauf** wertet die Richtlinie für einen beschriebenen Benutzer und Kontext aus und markiert, welche Regeln wahr, falsch oder ausstehend waren.
- **Versionen** bewahrt frühere Stände auf, damit Sie sie vergleichen können.
- Änderungen wirken innerhalb von 10 Sekunden auf aktive Sitzungen; eine nicht mehr erlaubte Sitzung wird beendet.

Hat jemand anderes die Richtlinie während Ihrer Bearbeitung gespeichert, werden Sie gefragt, wie die beiden Fassungen zusammengeführt werden sollen.
