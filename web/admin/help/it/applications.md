# Applicazioni

Un'applicazione è una destinazione interna web o di desktop remoto che gli utenti raggiungono tramite il gateway.

- Gli **amministratori di sistema** definiscono dove punta un'applicazione: indirizzo, protocollo e gruppo di Ray.
- Gli **amministratori delle policy** assegnano la policy che decide chi può usarla.
- Un'applicazione senza una policy che consenta l'accesso è irraggiungibile e invisibile agli utenti (negazione predefinita).
- Per RDP, VNC, SSH e telnet puoi impostare la modalità di registrazione: disattivata, attiva od obbligatoria. In modalità *obbligatoria* una sessione che non può essere registrata non si avvia.

La modifica dell'host di destinazione cancella le credenziali memorizzate dell'applicazione.
