# Tokenuri de înregistrare

Un token de înregistrare permite unui Ray nou să se alăture o singură dată unui grup de Ray-uri.

- Tokenul este afișat o singură dată, imediat după creare. Copiați-l imediat în configurația Ray-ului.
- La un token nou, dialogul afișează și fixarea CA. Pentru un token de Ray, copiați rândul `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` în mediul Ray-ului lângă token: la înregistrare, Ray-ul va accepta doar aceste autorități de certificare. Pentru un token de plan de date, fixarea pentru aderare este valoarea `dataplane.edge.joinCAFingerprint`. Fixarea este publică și rămâne vizibilă pe pagina tokenului. Tokenurile de la un plan de control mai vechi nu au fixare.
- Un token expiră după perioada de valabilitate și este consumat de prima înregistrare reușită.
- Ștergeți tokenurile de care nu mai aveți nevoie.
