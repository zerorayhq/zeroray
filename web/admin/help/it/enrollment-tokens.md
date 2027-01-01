# Token di registrazione

Un token di registrazione consente a un nuovo Ray di unirsi una sola volta a un gruppo di Ray.

- Il token viene mostrato una sola volta, subito dopo la creazione. Copialo immediatamente nella configurazione del Ray.
- Con un nuovo token la finestra mostra anche il suo pin della CA. Per un token di Ray, passa la riga `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` al Ray come variabile d'ambiente, insieme al token: una versione del Ray che supporta il pinning della CA si fida quindi solo di queste autorità di certificazione durante la registrazione. Per un token del piano dati, il pin di adesione è l'impronta della radice che firma ora, il valore di `dataplane.edge.joinCAFingerprint`; durante una rotazione della radice, cambia il pin con quello della nuova radice prima che la vecchia radice venga ritirata (vedi `docs/operations/certificates.md`). Il pin è pubblico e resta visibile nella pagina del token. I token di un piano di controllo precedente non hanno pin.
- Un token scade al termine del periodo di validità e viene consumato dalla prima registrazione riuscita.
- Elimina i token che non ti servono più.
