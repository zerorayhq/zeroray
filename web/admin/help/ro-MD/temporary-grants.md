# Permisiuni temporare

O cerere de acces aprobată creează o permisiune temporară: utilizatorul poate folosi aplicația de la aprobare până la sfârșitul permisiunii. Primele sunt permisiunile active care se termină cel mai curând.

- Cât timp o permisiune este activă, regula **Acces temporar** din politica aplicației este adevărată pentru acel utilizator. Permisiunea nu anulează niciodată celelalte reguli ale politicii.
- **Revocați** încheie imediat o permisiune. Introduceți un motiv; acesta este scris în jurnalul de audit. Sesiunile care depind de permisiune se închid în 10 secunde; accesul pe care utilizatorul îl are oricum rămâne. Motivul poate avea cel mult 500 de caractere.
- O permisiune se încheie singură la ora de sfârșit. Nu poate fi prelungită; utilizatorul depune în schimb o cerere nouă.
- Permisiunile pot fi revocate de administratorii de politici și de aprobatorii de acces. Administratorii de sistem și auditorii le pot doar vizualiza.
