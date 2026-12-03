# Furnizori de identitate

Utilizatorii și administratorii se autentifică prin furnizori de identitate OpenID Connect.

- Introduceți emitentul, ID-ul clientului și secretul clientului înregistrate la furnizor. Secretele sunt stocate criptat și nu mai sunt afișate niciodată.
- Claim-urile de grup asociază utilizatorii cu grupurile folosite în politici și cu rolurile de administrator.
- Dezactivați un furnizor pentru a opri noile autentificări prin el; sesiunile existente se încheie la următoarea verificare.
- **Claim-ul identificatorului persoanei** (doar Keycloak) indică un claim care identifică aceeași persoană în clientul portalului și în clientul de administrare, astfel încât nimeni să nu-și aprobe propria cerere de acces cu o altă autentificare. Microsoft Entra ID folosește întotdeauna ID-ul chiriașului și al obiectului și are nevoie de domeniul `profile`.
