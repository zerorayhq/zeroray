# Aufzeichnungen

Sitzungen zu RDP-, VNC-, SSH- und Telnet-Anwendungen werden aufgezeichnet, wenn der Aufzeichnungsmodus der Anwendung dies verlangt.

## Eine Aufzeichnung finden

- Filtern Sie nach Anwendung, Benutzer-ID, Sitzungs-ID und Zeitraum und wählen Sie **Filter anwenden**. **Zurücksetzen** zeigt wieder alle Aufzeichnungen.
- Die Filter sind Teil der Seitenadresse: Speichern oder teilen Sie eine gefilterte Liste als Lesezeichen und kehren Sie mit der Zurück-Schaltfläche des Browsers zu einer früheren Suche zurück.
- Wählen Sie in der Liste einen Benutzer oder eine Anwendung, um nur deren Aufzeichnungen anzuzeigen.
- Von einem Eintrag im Audit-Protokoll führt **Aufzeichnung öffnen** direkt zur Aufzeichnung dieser Sitzung, zum Zeitpunkt des Eintrags.

## Wiedergabe

- **Wiedergabe starten** lädt die Aufzeichnung. Ein Link startet nie von selbst eine Wiedergabe.
- Halten Sie an, springen Sie mit dem Schieberegler und ändern Sie die Geschwindigkeit (0,5× bis 8×).
- **Ereignisse** listet Momente aus der Aufzeichnung: Beginn und Ende der Sitzung, Änderungen der Bildschirmgröße, Tastatureingaben, Mausklicks, Übertragungen über die Zwischenablage und von Dateien, Fehler und Abschnitte ohne Aktivität. Wählen Sie ein Ereignis, um dorthin zu springen, oder verwenden Sie **Vorheriges Ereignis** und **Nächstes Ereignis**. Eingegebener Text wird in der Liste nicht angezeigt.
- **Inaktive Abschnitte überspringen** springt über Abschnitte von 10 Sekunden oder mehr ohne Bildschirmänderungen oder Eingaben.
- Tastatur, wenn die Wiedergabe den Fokus hat: Leertaste oder K spielt ab oder pausiert, die Pfeiltasten links und rechts springen 5 Sekunden, Umschalt mit Pfeiltaste springt zum vorherigen oder nächsten Ereignis, Pos1 und Ende springen an den Anfang und das Ende.
- **Link zu dieser Position** liefert eine Adresse, die die Aufzeichnung an der aktuellen Stelle öffnet.

## Audit-Spur

- **Verwandte Einträge** verlinkt die Audit-Ereignisse der Sitzung während der Aufzeichnung, alle Ereignisse der Sitzung, die Wiedergaben und Exporte dieser Aufzeichnung und das Ereignis, das ihre Integrität verankert.

## Regeln

- **Exportieren** lädt die Aufzeichnungsdatei herunter.
- Jede Wiedergabe und jeder Export wird protokolliert. Nur die Rollen Auditor und Systemadministrator können Aufzeichnungen öffnen.
- Aufzeichnungen werden nach Ablauf der Aufbewahrungsfrist (standardmäßig 90 Tage) automatisch gelöscht; manuelles Löschen wird protokolliert.
