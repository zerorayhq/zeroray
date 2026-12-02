# Provider di identità

Utenti e amministratori accedono tramite provider di identità OpenID Connect.

- Inserisci l'emittente, l'ID client e il segreto del client registrati presso il provider. I segreti vengono conservati cifrati e non vengono mai più mostrati.
- I claim dei gruppi associano gli utenti ai gruppi usati nelle policy e ai ruoli amministrativi.
- Disattiva un provider per impedire nuovi accessi tramite esso; le sessioni esistenti terminano al controllo successivo.
