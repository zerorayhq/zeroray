# Identitätsanbieter

Benutzer und Administratoren melden sich über OpenID-Connect-Identitätsanbieter an.

- Geben Sie den Aussteller, die Client-ID und das beim Anbieter registrierte Client-Geheimnis ein. Geheimnisse werden verschlüsselt gespeichert und nie wieder angezeigt.
- Gruppenangaben ordnen Benutzer den in Richtlinien verwendeten Gruppen und den Administrationsrollen zu.
- Deaktivieren Sie einen Anbieter, um neue Anmeldungen darüber zu verhindern; bestehende Sitzungen enden bei ihrer nächsten Prüfung.
- **Claim der Personenkennung** (nur Keycloak) nennt einen Claim, der dieselbe Person im Portal-Client und im Admin-Client kennzeichnet, damit niemand unter einer anderen Anmeldung die eigene Zugriffsanfrage genehmigt. Microsoft Entra ID verwendet immer Mandanten- und Objekt-ID und benötigt den Scope `profile`.
