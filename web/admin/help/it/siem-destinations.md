# Esportazione SIEM

Le voci di audit vengono inoltrate al tuo sistema di gestione delle informazioni e degli eventi di sicurezza tramite syslog.

- Scegli il formato: CEF o un formato strutturato chiave-valore.
- Usa TCP con TLS quando possibile; UDP è disponibile ma può perdere messaggi.
- La consegna avviene almeno una volta: dopo un'interruzione l'esportazione riprende da dove si era fermata.
