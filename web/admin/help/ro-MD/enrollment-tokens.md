# Tokenuri de înregistrare

Un token de înregistrare permite unui Ray nou să se alăture o singură dată unui grup de Ray-uri.

- Tokenul este afișat o singură dată, imediat după creare. Copiați-l imediat în configurația Ray-ului.
- La un token nou, dialogul afișează și fixarea CA. Pentru un token de Ray, transmiteți rândul `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` Ray-ului ca variabilă de mediu, împreună cu tokenul: o versiune de Ray care acceptă fixarea CA va avea apoi încredere la înregistrare doar în aceste autorități de certificare. Pentru un token de plan de date, fixarea pentru aderare este amprenta rădăcinii care semnează acum, valoarea `dataplane.edge.joinCAFingerprint`; în timpul unei rotații a rădăcinii, schimbați fixarea la noua rădăcină înainte ca vechea rădăcină să fie retrasă (vedeți `docs/operations/certificates.md`). Fixarea este publică și rămâne vizibilă pe pagina tokenului. Tokenurile de la un plan de control mai vechi nu au fixare.
- Un token expiră după perioada de valabilitate și este consumat de prima înregistrare reușită.
- Ștergeți tokenurile de care nu mai aveți nevoie.
