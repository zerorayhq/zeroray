# Autorizzazioni temporanee

Una richiesta di accesso approvata crea un'autorizzazione temporanea: l'utente può usare l'applicazione dall'approvazione fino alla fine dell'autorizzazione. In cima ci sono le autorizzazioni attive che terminano prima.

- Finché un'autorizzazione è attiva, la regola **Accesso temporaneo** della policy dell'applicazione è vera per quell'utente. L'autorizzazione non scavalca mai le altre regole della policy.
- **Revoca** termina subito un'autorizzazione. Indica un motivo; viene scritto nel registro di audit. Le sessioni che dipendono dall'autorizzazione si chiudono entro 10 secondi; l'accesso che l'utente ha comunque resta. Il motivo può avere al massimo 500 caratteri.
- Un'autorizzazione termina da sola alla sua scadenza. Non si può prolungare; l'utente presenta invece una nuova richiesta.
- Gli amministratori delle policy e gli approvatori degli accessi possono revocare le autorizzazioni. Gli amministratori di sistema e i revisori possono solo visualizzarle.
