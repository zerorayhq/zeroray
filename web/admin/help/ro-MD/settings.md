# Setări de sistem

Setări care se aplică întregului gateway, cum ar fi durata sesiunilor, intervalul de reevaluare a politicilor și perioadele de păstrare.

- Doar administratorii de sistem pot modifica setările.
- Dacă altcineva a salvat setările în timp ce le editați, veți fi întrebat ce valori să păstrați.
- **Termen de decizie pentru cererile de acces** stabilește cât timp așteaptă o cerere de acces o decizie înainte să expire (între 1 oră și 7 zile).
- **Furnizor de identitate pentru aprobatori** este furnizorul de identitate prin care administratorii trebuie să se autentifice pentru a aproba sau respinge cereri de acces. *Nesetat* funcționează doar cât timp exact un furnizor de identitate activat permite autentificarea administratorilor; imediat ce o permite un al doilea, nimeni nu poate decide până când alegeți unul, așa că alegeți-l imediat ce sunt configurați mai mulți furnizori. Dacă furnizorul ales este dezactivat sau nu are client de administrare, orice decizie este refuzată (un avertisment o spune) și niciun alt furnizor nu îi ia locul. Furnizorul ales nu poate fi șters; dezactivarea lui este permisă. Revocarea permisiunilor temporare nu este afectată.
