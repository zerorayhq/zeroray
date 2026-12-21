# Policy

Una policy è un albero di regole combinate con **tutte** (AND), **almeno una** (OR) e **non**. Le sotto-policy sono alberi riutilizzabili a cui fanno riferimento altre policy.

- Costruisci l'albero nella vista **Albero** oppure modifica il documento direttamente nella vista **JSON**. Gli alberi non validi non possono essere salvati; il problema viene mostrato accanto al nodo.
- Tipi di regola: utente, gruppo, browser, versione minima del browser, sistema operativo, intervallo di date, fascia oraria settimanale, paese, intervalli IP e webhook.
- La **simulazione** valuta la policy per un utente e un contesto descritti e indica quali regole erano vere, false o in sospeso.
- Le **versioni** conservano le revisioni precedenti per poterle confrontare.
- Le modifiche raggiungono le sessioni attive entro 10 secondi; una sessione non più consentita termina.

Se qualcun altro ha salvato la policy mentre la stavi modificando, ti viene chiesto come unire le due versioni.

- La regola **Accesso temporaneo** è vera finché l'utente ha un'autorizzazione temporanea approvata e permette agli utenti idonei di richiedere l'accesso nel portale. **Durata massima** limita la richiesta (predefinita 8 ore, al massimo 720). La prova può presumere un'autorizzazione attiva e mostra se l'utente potrebbe richiedere l'accesso.

Una voce contrassegnata con **Gestito da** *strumento* viene mantenuta allineata da quello strumento, ad esempio dall'operatore Kubernetes; accanto è mostrato il riferimento dello strumento. Le modifiche durature vanno fatte nello strumento: la sua prossima sincronizzazione sovrascrive le modifiche fatte qui, perciò l'interfaccia di amministrazione chiede conferma prima di salvare o eliminare una voce di questo tipo. Un contrassegno il cui strumento non esiste più può essere rimosso o passato a un altro strumento solo tramite l'Admin API, non nell'interfaccia di amministrazione.

Per l'operatore Kubernetes il riferimento è *istanza*/*namespace*/*kind*/*nome* della risorsa personalizzata che dichiara la voce (il namespace è vuoto per una ClusterAccessPolicy), e l'avviso nella pagina di dettaglio nomina quella risorsa personalizzata; per il provider OpenTofu è il `managed_by_id` della sua configurazione.
