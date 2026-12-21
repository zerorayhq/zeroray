# Gruppi di Ray

Un gruppo di Ray è un insieme di Ray nello stesso segmento di rete. Le applicazioni vengono raggiunte tramite un gruppo, quindi qualsiasi Ray funzionante del gruppo può trasportare il traffico.

- Per la ridondanza, inserisci almeno due Ray in un gruppo.
- Un gruppo usato da applicazioni non può essere eliminato.

Una voce contrassegnata con **Gestito da** *strumento* viene mantenuta allineata da quello strumento, ad esempio dall'operatore Kubernetes; accanto è mostrato il riferimento dello strumento. Le modifiche durature vanno fatte nello strumento: la sua prossima sincronizzazione sovrascrive le modifiche fatte qui, perciò l'interfaccia di amministrazione chiede conferma prima di salvare o eliminare una voce di questo tipo. Un contrassegno il cui strumento non esiste più può essere rimosso o passato a un altro strumento solo tramite l'Admin API, non nell'interfaccia di amministrazione.

Per l'operatore Kubernetes il riferimento è *istanza*/*namespace*/*kind*/*nome* della risorsa personalizzata che dichiara la voce (il namespace è vuoto per una ClusterAccessPolicy), e l'avviso nella pagina di dettaglio nomina quella risorsa personalizzata; per il provider OpenTofu è il `managed_by_id` della sua configurazione.
