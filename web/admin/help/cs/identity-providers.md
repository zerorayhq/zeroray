# Poskytovatelé identit

Uživatelé a správci se přihlašují přes poskytovatele identit OpenID Connect.

- Zadejte vydavatele, ID klienta a tajný klíč klienta zaregistrovaného u poskytovatele. Tajné klíče se ukládají šifrovaně a už se nikdy nezobrazí.
- Claimy skupin přiřazují uživatele ke skupinám používaným v pravidlech a k rolím správců.
- Vypnutím poskytovatele zastavíte nová přihlášení přes něj; existující relace skončí při příští kontrole.
- **Claim identifikátoru osoby** (jen Keycloak) určuje claim, který označuje stejnou osobu v klientovi portálu i v administračním klientovi, aby nikdo neschválil svou vlastní žádost o přístup pod jiným přihlášením. Microsoft Entra ID vždy používá ID tenanta a objektu a potřebuje rozsah `profile`.
