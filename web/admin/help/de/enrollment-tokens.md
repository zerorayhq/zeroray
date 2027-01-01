# Registrierungstoken

Ein Registrierungstoken erlaubt einem neuen Ray, einer Ray-Gruppe einmalig beizutreten.

- Das Token wird nur einmal angezeigt, direkt nach dem Erstellen. Übertragen Sie es sofort in die Konfiguration des Rays.
- Bei einem neuen Token zeigt der Dialog auch seinen CA-Pin. Kopieren Sie bei einem Ray-Token die Zeile `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` neben dem Token in die Umgebung des Rays: Bei der Registrierung akzeptiert der Ray dann nur diese Zertifizierungsstellen. Bei einem Data-Plane-Token ist der Beitritts-Pin der Wert von `dataplane.edge.joinCAFingerprint`. Der Pin ist öffentlich und bleibt auf der Seite des Tokens sichtbar. Token einer älteren Control Plane haben keinen Pin.
- Ein Token läuft nach seiner Gültigkeitsdauer ab und wird durch die erste erfolgreiche Registrierung verbraucht.
- Löschen Sie Token, die Sie nicht mehr benötigen.
