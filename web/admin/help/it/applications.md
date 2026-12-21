# Applicazioni

Un'applicazione è una destinazione interna web o di desktop remoto che gli utenti raggiungono tramite il gateway.

- Gli **amministratori di sistema** definiscono dove punta un'applicazione: indirizzo, protocollo e gruppo di Ray.
- Gli **amministratori delle policy** assegnano la policy che decide chi può usarla.
- Un'applicazione senza una policy che consenta l'accesso è irraggiungibile e invisibile agli utenti (negazione predefinita).
- Per RDP, VNC, SSH e telnet puoi impostare la modalità di registrazione: disattivata, attiva od obbligatoria. In modalità *obbligatoria* una sessione che non può essere registrata non si avvia.

La modifica dell'host di destinazione cancella le credenziali memorizzate dell'applicazione.

Una voce contrassegnata con **Gestito da** *strumento* viene mantenuta allineata da quello strumento, ad esempio dall'operatore Kubernetes; accanto è mostrato il riferimento dello strumento. Le modifiche durature vanno fatte nello strumento: la sua prossima sincronizzazione sovrascrive le modifiche fatte qui, perciò l'interfaccia di amministrazione chiede conferma prima di salvare o eliminare una voce di questo tipo. Un contrassegno il cui strumento non esiste più può essere rimosso o passato a un altro strumento solo tramite l'Admin API, non nell'interfaccia di amministrazione.

Per l'operatore Kubernetes il riferimento è *istanza*/*namespace*/*kind*/*nome* della risorsa personalizzata che dichiara la voce (il namespace è vuoto per una ClusterAccessPolicy), e l'avviso nella pagina di dettaglio nomina quella risorsa personalizzata; per il provider OpenTofu è il `managed_by_id` della sua configurazione.
