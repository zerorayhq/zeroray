# Token API

I token API consentono a script e altri sistemi di usare l'Admin API con uno dei tre ruoli amministrativi.

- Il valore del token viene mostrato una sola volta, subito dopo la creazione. Conservalo in un archivio di segreti.
- La creazione di un token equivale all'assegnazione di un ruolo amministrativo e viene registrata nell'audit con l'autore e il ruolo.
- Ogni modifica eseguita con un token viene registrata nell'audit e attribuita al token.
- Elimina un token per revocarlo.
