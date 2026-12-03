# Înregistrări

Sesiunile către aplicații RDP, VNC, SSH și telnet sunt înregistrate atunci când modul de înregistrare al aplicației o cere.

## Găsirea unei înregistrări

- Filtrați după aplicație, ID utilizator, ID sesiune și interval de timp, apoi alegeți **Aplică filtrele**. **Resetare** afișează din nou toate înregistrările.
- Filtrele fac parte din adresa paginii: salvați o listă filtrată ca marcaj sau partajați-o și reveniți la o căutare anterioară cu butonul Înapoi al browserului.
- În listă, selectați un utilizator sau o aplicație pentru a afișa doar înregistrările lor.
- Dintr-o intrare a jurnalului de audit, **Deschide înregistrarea** duce direct la înregistrarea acelei sesiuni, la momentul intrării.

## Redare

- **Pornește redarea** încarcă înregistrarea. Un link nu pornește niciodată singur o redare.
- Întrerupeți, derulați cu glisorul și schimbați viteza (de la 0,5× la 8×).
- **Evenimente** enumeră momentele găsite în înregistrare: începutul și sfârșitul sesiunii, schimbările dimensiunii ecranului, introducerea de la tastatură, clicurile de mouse, transferurile prin clipboard și de fișiere, erorile și perioadele fără activitate. Selectați un eveniment pentru a sări la el sau folosiți **Evenimentul anterior** și **Evenimentul următor**. Textul tastat nu apare în listă.
- **Sari peste perioadele de inactivitate** sare peste porțiunile de 10 secunde sau mai mult fără schimbări pe ecran sau introducere.
- Tastatură, când playerul are focusul: Spațiu sau K pornește sau întrerupe redarea, săgețile stânga și dreapta mută cu 5 secunde, Shift cu o săgeată sare la evenimentul anterior sau următor, Home și End merg la început și la sfârșit.
- **Link către această poziție** oferă o adresă care deschide înregistrarea la momentul curent.

## Urma de audit

- **Legături** duce la evenimentele de audit ale sesiunii în timpul înregistrării, la toate evenimentele sesiunii, la redările și exporturile acestei înregistrări și la evenimentul care îi ancorează integritatea.

## Reguli

- **Exportă** descarcă fișierul înregistrării.
- Fiecare redare și export sunt auditate. Doar auditorii și administratorii de sistem pot deschide înregistrările.
- Înregistrările sunt șterse automat după perioada de păstrare (implicit 90 de zile); ștergerea manuală este auditată.
