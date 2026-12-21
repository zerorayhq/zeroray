# Aplicații

O aplicație este o țintă internă web sau de desktop la distanță pe care utilizatorii o accesează prin gateway.

- **Administratorii de sistem** definesc unde indică o aplicație: adresa, protocolul și grupul de Ray-uri.
- **Administratorii de politici** atribuie politica ce decide cine o poate folosi.
- O aplicație fără o politică care permite accesul este inaccesibilă și invizibilă pentru utilizatori (refuz implicit).
- Pentru RDP, VNC, SSH și telnet puteți seta modul de înregistrare: dezactivat, activat sau obligatoriu. În modul *obligatoriu*, o sesiune care nu poate fi înregistrată nu pornește.

Schimbarea gazdei țintă șterge datele de autentificare stocate ale aplicației.

O intrare marcată **Gestionat de** *instrument* este menținută sincronizată de acel instrument, de exemplu de operatorul Kubernetes; lângă ea este afișat identificatorul instrumentului. Faceți modificările permanente în instrument: următoarea sa sincronizare suprascrie modificările făcute aici, de aceea interfața de administrare cere confirmare înainte de a salva sau șterge o astfel de intrare. Un marcaj al cărui instrument nu mai există poate fi șters sau transferat altui instrument doar prin Admin API, nu în interfața de administrare.

Pentru operatorul Kubernetes, identificatorul este *instanță*/*spațiu de nume*/*kind*/*nume* al resursei personalizate care declară intrarea (spațiul de nume este gol pentru o ClusterAccessPolicy), iar notificarea de pe pagina de detalii numește acea resursă personalizată; pentru furnizorul OpenTofu este `managed_by_id` al configurației sale.
