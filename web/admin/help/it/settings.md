# Impostazioni di sistema

Impostazioni valide per l'intero gateway, come la durata delle sessioni, l'intervallo di rivalutazione delle policy e i periodi di conservazione.

- Solo gli amministratori di sistema possono modificare le impostazioni.
- Se qualcun altro ha salvato le impostazioni mentre le stavi modificando, ti viene chiesto quali valori mantenere.
- **Termine per decidere le richieste di accesso** stabilisce quanto una richiesta di accesso attende una decisione prima di scadere (da 1 ora a 7 giorni).
- **Provider di identità degli approvatori** è il provider di identità tramite cui gli amministratori devono accedere per approvare o respingere le richieste di accesso. *Non impostato* funziona solo finché esattamente un provider di identità abilitato consente l'accesso amministrativo; appena lo consente un secondo, nessuno può decidere finché non ne scegli uno, quindi sceglilo non appena è configurato più di un provider. Se il provider scelto è disabilitato o non ha un client amministrativo, ogni decisione viene negata (un avviso lo segnala) e nessun altro provider ne prende il posto. Il provider scelto non può essere eliminato; disabilitarlo è consentito. La revoca delle autorizzazioni temporanee non è interessata.
