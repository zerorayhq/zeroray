# Politici

O politică este un arbore de reguli combinate cu **toate** (ȘI), **oricare** (SAU) și **nu**. Subpoliticile sunt arbori reutilizabili la care fac referire alte politici.

- Construiți arborele în vizualizarea **Arbore** sau editați documentul direct în vizualizarea **JSON**. Arborii nevalizi nu pot fi salvați; problema este afișată lângă nod.
- Tipuri de reguli: utilizator, grup, browser, versiunea minimă a browserului, sistem de operare, interval de date, interval orar săptămânal, țară, intervale IP și webhook.
- **Simularea** evaluează politica pentru un utilizator și un context descrise și marchează ce reguli au fost adevărate, false sau în așteptare.
- **Versiunile** păstrează reviziile anterioare pentru a le putea compara.
- Modificările ajung la sesiunile active în 10 secunde; o sesiune care nu mai este permisă se încheie.

Dacă altcineva a salvat politica în timp ce o editați, veți fi întrebat cum să îmbinați cele două versiuni.

- Regula **Acces temporar** este adevărată cât timp utilizatorul are o permisiune temporară aprobată și le permite utilizatorilor eligibili să solicite acces în portal. **Durata maximă** limitează cererea (implicit 8 ore, cel mult 720). Simularea poate presupune o permisiune activă și arată dacă utilizatorul ar putea solicita acces.

O intrare marcată **Gestionat de** *instrument* este menținută sincronizată de acel instrument, de exemplu de operatorul Kubernetes; lângă ea este afișat identificatorul instrumentului. Faceți modificările permanente în instrument: următoarea sa sincronizare suprascrie modificările făcute aici, de aceea interfața de administrare cere confirmare înainte de a salva sau șterge o astfel de intrare. Un marcaj al cărui instrument nu mai există poate fi șters sau transferat altui instrument doar prin Admin API, nu în interfața de administrare.

Pentru operatorul Kubernetes, identificatorul este *instanță*/*spațiu de nume*/*kind*/*nume* al resursei personalizate care declară intrarea (spațiul de nume este gol pentru o ClusterAccessPolicy), iar notificarea de pe pagina de detalii numește acea resursă personalizată; pentru furnizorul OpenTofu este `managed_by_id` al configurației sale.
