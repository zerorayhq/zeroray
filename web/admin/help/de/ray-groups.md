# Ray-Gruppen

Eine Ray-Gruppe ist eine Menge von Rays im selben Netzsegment. Anwendungen werden über eine Gruppe erreicht, sodass jeder funktionsfähige Ray darin den Verkehr übernehmen kann.

- Nehmen Sie für Redundanz mindestens zwei Rays in eine Gruppe auf.
- Eine von Anwendungen verwendete Gruppe kann nicht gelöscht werden.

Ein Eintrag mit der Markierung **Verwaltet von** *Werkzeug* wird von diesem Werkzeug abgeglichen, zum Beispiel vom Kubernetes-Operator; die Referenz des Werkzeugs steht daneben. Nehmen Sie dauerhafte Änderungen im Werkzeug vor: Seine nächste Synchronisierung überschreibt Änderungen von hier, deshalb fragt die Admin-Oberfläche nach, bevor sie einen solchen Eintrag speichert oder löscht. Eine Markierung, deren Werkzeug nicht mehr existiert, lässt sich nur über die Admin-API entfernen oder an ein anderes Werkzeug übergeben, nicht in der Admin-Oberfläche.

Beim Kubernetes-Operator lautet die Referenz *Instanz*/*Namespace*/*Kind*/*Name* der Custom Resource, die den Eintrag deklariert (der Namespace ist bei einer ClusterAccessPolicy leer), und der Hinweis auf der Detailseite nennt diese Custom Resource; beim OpenTofu-Provider ist es die `managed_by_id` seiner Konfiguration.
