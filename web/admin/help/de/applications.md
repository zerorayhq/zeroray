# Anwendungen

Eine Anwendung ist ein internes Web- oder Fernzugriffsziel, das Benutzer über das Gateway erreichen.

- Die Rolle **Systemadministrator** legt fest, wohin eine Anwendung zeigt: Adresse, Protokoll und Ray-Gruppe.
- Die Rolle **Richtlinienadministrator** weist die Richtlinie zu, die entscheidet, wer sie nutzen darf.
- Eine Anwendung ohne erlaubende Richtlinie ist für Benutzer unerreichbar und unsichtbar (standardmäßig verweigert).
- Für RDP, VNC, SSH und Telnet legen Sie den Aufzeichnungsmodus fest: aus, ein oder erforderlich. Im Modus *erforderlich* startet eine Sitzung nicht, wenn sie nicht aufgezeichnet werden kann.

Eine Änderung des Zielhosts löscht gespeicherte Anmeldedaten der Anwendung.

Ein Eintrag mit der Markierung **Verwaltet von** *Werkzeug* wird von diesem Werkzeug abgeglichen, zum Beispiel vom Kubernetes-Operator; die Referenz des Werkzeugs steht daneben. Nehmen Sie dauerhafte Änderungen im Werkzeug vor: Seine nächste Synchronisierung überschreibt Änderungen von hier, deshalb fragt die Admin-Oberfläche nach, bevor sie einen solchen Eintrag speichert oder löscht. Eine Markierung, deren Werkzeug nicht mehr existiert, lässt sich nur über die Admin-API entfernen oder an ein anderes Werkzeug übergeben, nicht in der Admin-Oberfläche.

Beim Kubernetes-Operator lautet die Referenz *Instanz*/*Namespace*/*Kind*/*Name* der Custom Resource, die den Eintrag deklariert (der Namespace ist bei einer ClusterAccessPolicy leer), und der Hinweis auf der Detailseite nennt diese Custom Resource; beim OpenTofu-Provider ist es die `managed_by_id` seiner Konfiguration.
