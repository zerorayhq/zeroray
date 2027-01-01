# Registrierungstoken

Ein Registrierungstoken erlaubt einem neuen Ray, einer Ray-Gruppe einmalig beizutreten.

- Das Token wird nur einmal angezeigt, direkt nach dem Erstellen. Übertragen Sie es sofort in die Konfiguration des Rays.
- Bei einem neuen Token zeigt der Dialog auch seinen CA-Pin. Übergeben Sie bei einem Ray-Token die Zeile `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` zusammen mit dem Token als Umgebungsvariable an den Ray: Eine Ray-Version, die CA-Pinning unterstützt, vertraut bei der Registrierung dann nur diesen Zertifizierungsstellen. Bei einem Data-Plane-Token ist der Beitritts-Pin der Fingerabdruck der Root, die jetzt signiert, der Wert von `dataplane.edge.joinCAFingerprint`; ändern Sie den Pin während einer Root-Rotation auf die neue Root, bevor die alte Root ausgemustert wird (siehe `docs/operations/certificates.md`). Der Pin ist öffentlich und bleibt auf der Seite des Tokens sichtbar. Token einer älteren Control Plane haben keinen Pin.
- Ein Token läuft nach seiner Gültigkeitsdauer ab und wird durch die erste erfolgreiche Registrierung verbraucht.
- Löschen Sie Token, die Sie nicht mehr benötigen.
