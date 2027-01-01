# Token di registrazione

Un token di registrazione consente a un nuovo Ray di unirsi una sola volta a un gruppo di Ray.

- Il token viene mostrato una sola volta, subito dopo la creazione. Copialo immediatamente nella configurazione del Ray.
- Con un nuovo token la finestra mostra anche il suo pin della CA. Per un token di Ray, copia la riga `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` nell'ambiente del Ray accanto al token: durante la registrazione il Ray accetta quindi solo queste autorità di certificazione. Per un token del piano dati, il pin di adesione è il valore di `dataplane.edge.joinCAFingerprint`. Il pin è pubblico e resta visibile nella pagina del token. I token di un piano di controllo precedente non hanno pin.
- Un token scade al termine del periodo di validità e viene consumato dalla prima registrazione riuscita.
- Elimina i token che non ti servono più.
