# Richieste di accesso

Gli utenti del portale possono chiedere un accesso temporaneo a un'applicazione la cui policy contiene una regola **Accesso temporaneo**. Ogni richiesta indica una durata e una motivazione.

- L'elenco si apre con le richieste in attesa; in cima c'è quella con il termine per la decisione più vicino. L'intera coda in attesa viene caricata prima dell'ordinamento, fino a 1.000 richieste; se ne attendono di più, un avviso indica che l'elenco è incompleto; restringilo con i filtri. Con un altro stato le richieste più recenti sono in cima. Il contrassegno nella navigazione indica quante richieste attendono.
- **Approva** concede l'accesso da subito per la durata richiesta. Puoi ridurla (almeno 15 minuti), mai allungarla. Tutte le altre regole della policy, come un secondo fattore o una fascia oraria, restano valide quando l'utente apre l'applicazione.
- **Respingi** chiude la richiesta. Un commento facoltativo viene mostrato all'utente nel portale.
- Nessuno decide la propria richiesta, nemmeno con un altro accesso: sulle tue richieste i pulsanti mancano. Un amministratore il cui accesso non fornisce un identificativo della persona non può decidere.
- Le approvazioni e i rifiuti degli amministratori arrivano solo da un provider di identità, il **provider di identità degli approvatori** (impostazioni di sistema). Quando un avviso sopra l'elenco dice che non puoi decidere le richieste, ne indica il motivo: non è possibile determinare un provider di identità degli approvatori (più di un provider consente l'accesso amministrativo e nessuno è scelto, oppure quello scelto è disabilitato o non ha un client amministrativo), hai effettuato l'accesso tramite un altro provider (accedi tramite il provider di identità degli approvatori; il suo nome è mostrato se il tuo ruolo può leggere i provider di identità), oppure il tuo accesso non fornisce un identificativo della persona. In questi casi i pulsanti di decisione mancano su tutte le richieste.
- Una richiesta che nessuno decide scade al suo termine (Impostazioni di sistema).
- Commenti e motivazioni vengono scritti nel registro di audit ed esportati nel SIEM; non inserire segreti.
- Le richieste vengono decise dagli amministratori delle policy e dagli approvatori degli accessi. Gli amministratori di sistema e i revisori possono solo visualizzarle.
