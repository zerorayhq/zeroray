# Richtlinien

Eine Richtlinie ist ein Baum aus Regeln, verknüpft mit **alle** (UND), **eine von** (ODER) und **nicht**. Teilrichtlinien sind wiederverwendbare Bäume, auf die andere Richtlinien verweisen.

- Bauen Sie den Baum in der Ansicht **Baum** auf oder bearbeiten Sie das Dokument direkt in der Ansicht **JSON**. Ungültige Bäume können nicht gespeichert werden; der Fehler wird am betroffenen Knoten angezeigt.
- Regeltypen: Benutzer, Gruppe, Browser, Mindestversion des Browsers, Betriebssystem, Datumsbereich, wöchentliches Zeitfenster, Land, IP-Bereiche und Webhook.
- Der **Probelauf** wertet die Richtlinie für einen beschriebenen Benutzer und Kontext aus und markiert, welche Regeln wahr, falsch oder ausstehend waren.
- **Versionen** bewahrt frühere Stände auf, damit Sie sie vergleichen können.
- Änderungen wirken innerhalb von 10 Sekunden auf aktive Sitzungen; eine nicht mehr erlaubte Sitzung wird beendet.

Hat jemand anderes die Richtlinie während Ihrer Bearbeitung gespeichert, werden Sie gefragt, wie die beiden Fassungen zusammengeführt werden sollen.

- Die Regel **Befristeter Zugriff** ist wahr, solange der Benutzer eine genehmigte befristete Freigabe hat, und lässt berechtigte Benutzer im Portal Zugriff anfragen. **Höchstdauer** begrenzt die Anfrage (Standard 8 Stunden, höchstens 720). Der Probelauf kann eine aktive Freigabe annehmen und zeigt, ob der Benutzer Zugriff anfragen könnte.

Ein Eintrag mit der Markierung **Verwaltet von** *Werkzeug* wird von diesem Werkzeug abgeglichen, zum Beispiel vom Kubernetes-Operator; die Referenz des Werkzeugs steht daneben. Nehmen Sie dauerhafte Änderungen im Werkzeug vor: Seine nächste Synchronisierung überschreibt Änderungen von hier, deshalb fragt die Admin-Oberfläche nach, bevor sie einen solchen Eintrag speichert oder löscht. Eine Markierung, deren Werkzeug nicht mehr existiert, lässt sich nur über die Admin-API entfernen oder an ein anderes Werkzeug übergeben, nicht in der Admin-Oberfläche.

Beim Kubernetes-Operator lautet die Referenz *Instanz*/*Namespace*/*Kind*/*Name* der Custom Resource, die den Eintrag deklariert (der Namespace ist bei einer ClusterAccessPolicy leer), und der Hinweis auf der Detailseite nennt diese Custom Resource; beim OpenTofu-Provider ist es die `managed_by_id` seiner Konfiguration.
