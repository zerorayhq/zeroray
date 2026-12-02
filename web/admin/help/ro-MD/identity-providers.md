# Furnizori de identitate

Utilizatorii și administratorii se autentifică prin furnizori de identitate OpenID Connect.

- Introduceți emitentul, ID-ul clientului și secretul clientului înregistrate la furnizor. Secretele sunt stocate criptat și nu mai sunt afișate niciodată.
- Claim-urile de grup asociază utilizatorii cu grupurile folosite în politici și cu rolurile de administrator.
- Dezactivați un furnizor pentru a opri noile autentificări prin el; sesiunile existente se încheie la următoarea verificare.
