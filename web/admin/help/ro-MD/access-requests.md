# Cereri de acces

Utilizatorii portalului pot cere acces limitat în timp la o aplicație a cărei politică conține o regulă **Acces temporar**. Fiecare cerere indică o durată și o justificare.

- Lista se deschide cu cererile în așteptare; prima este cea cu cel mai apropiat termen de decizie. Întreaga coadă de cereri în așteptare se încarcă înainte de ordonare, până la 1.000 de cereri; dacă așteaptă mai multe, un aviz arată că lista este incompletă; restrângeți-o cu filtrele. La altă stare cererile cele mai noi sunt primele. Insigna din navigare arată câte cereri așteaptă.
- **Aprobați** acordă acces de acum pentru durata solicitată. O puteți scurta (cel puțin 15 minute), dar niciodată prelungi. Toate celelalte reguli ale politicii, de exemplu un al doilea factor sau un interval orar, rămân valabile când utilizatorul deschide aplicația.
- **Respingeți** încheie cererea. Un comentariu opțional îi este afișat utilizatorului în portal.
- Nimeni nu își decide propria cerere, nici cu o altă autentificare: la cererile dumneavoastră butoanele lipsesc. Un administrator a cărui autentificare nu furnizează un identificator al persoanei nu poate decide.
- Aprobările și respingerile făcute de administratori vin numai printr-un singur furnizor de identitate, **furnizorul de identitate pentru aprobatori** (setările sistemului). Când un aviz deasupra listei spune că nu puteți decide cereri, el indică motivul: nu se poate determina un furnizor de identitate pentru aprobatori (mai mulți furnizori permit autentificarea administratorilor și niciunul nu este ales, sau cel ales este dezactivat ori nu are client de administrare), v-ați autentificat prin alt furnizor (autentificați-vă prin furnizorul de identitate pentru aprobatori; numele lui este afișat dacă rolul dumneavoastră poate citi furnizorii de identitate), sau autentificarea dumneavoastră nu furnizează un identificator al persoanei. Butoanele de decizie lipsesc atunci la toate cererile.
- O cerere pe care nu o decide nimeni expiră la termenul ei (Setări de sistem).
- Comentariile și justificările sunt scrise în jurnalul de audit și exportate în SIEM; nu introduceți secrete.
- Cererile sunt decise de administratorii de politici și de aprobatorii de acces. Administratorii de sistem și auditorii le pot doar vizualiza.
