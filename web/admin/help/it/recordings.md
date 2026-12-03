# Registrazioni

Le sessioni verso applicazioni RDP, VNC, SSH e telnet vengono registrate quando la modalità di registrazione dell'applicazione lo richiede.

## Trovare una registrazione

- Filtra per applicazione, ID utente, ID sessione e intervallo di tempo, poi scegli **Applica filtri**. **Reimposta** mostra di nuovo tutte le registrazioni.
- I filtri fanno parte dell'indirizzo della pagina: salva un elenco filtrato nei segnalibri o condividilo, e usa il pulsante Indietro del browser per tornare a una ricerca precedente.
- Nell'elenco, seleziona un utente o un'applicazione per vedere solo le sue registrazioni.
- Da una voce del registro di audit, **Apri la registrazione** porta direttamente alla registrazione di quella sessione, al momento della voce.

## Riproduzione

- **Avvia riproduzione** carica la registrazione. Un collegamento non avvia mai da solo una riproduzione.
- Metti in pausa, spostati con il cursore e cambia la velocità (da 0,5× a 8×).
- **Eventi** elenca i momenti trovati nella registrazione: inizio e fine della sessione, cambi di dimensione dello schermo, input da tastiera, clic del mouse, trasferimenti tramite appunti e di file, errori e periodi senza attività. Seleziona un evento per saltarci, oppure usa **Evento precedente** ed **Evento successivo**. Il testo digitato non compare nell'elenco.
- **Salta i periodi di inattività** salta i tratti di 10 secondi o più senza cambiamenti dello schermo o input.
- Tastiera, con il lettore attivo: Spazio o K avvia o mette in pausa, le frecce sinistra e destra spostano di 5 secondi, Maiusc con una freccia passa all'evento precedente o successivo, Home e Fine vanno all'inizio e alla fine.
- **Collegamento a questa posizione** fornisce un indirizzo che apre la registrazione al momento attuale.

## Traccia di audit

- **Collegamenti** porta agli eventi di audit della sessione durante la registrazione, a tutti gli eventi della sessione, alle riproduzioni ed esportazioni di questa registrazione e all'evento che ne ancora l'integrità.

## Regole

- **Esporta** scarica il file della registrazione.
- Ogni riproduzione ed esportazione viene registrata nell'audit. Solo revisori e amministratori di sistema possono aprire le registrazioni.
- Le registrazioni vengono eliminate automaticamente dopo il periodo di conservazione (90 giorni per impostazione predefinita); l'eliminazione manuale viene registrata nell'audit.
