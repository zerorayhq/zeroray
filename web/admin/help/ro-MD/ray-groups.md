# Grupuri de Ray-uri

Un grup de Ray-uri este un set de Ray-uri din același segment de rețea. Aplicațiile sunt accesate printr-un grup, astfel încât orice Ray funcțional din el poate transporta traficul.

- Pentru redundanță, puneți cel puțin doi Ray-uri într-un grup.
- Un grup folosit de aplicații nu poate fi șters.

O intrare marcată **Gestionat de** *instrument* este menținută sincronizată de acel instrument, de exemplu de operatorul Kubernetes; lângă ea este afișat identificatorul instrumentului. Faceți modificările permanente în instrument: următoarea sa sincronizare suprascrie modificările făcute aici, de aceea interfața de administrare cere confirmare înainte de a salva sau șterge o astfel de intrare. Un marcaj al cărui instrument nu mai există poate fi șters sau transferat altui instrument doar prin Admin API, nu în interfața de administrare.
