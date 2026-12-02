# Export SIEM

Intrările de audit sunt transmise sistemului dumneavoastră de gestionare a informațiilor și evenimentelor de securitate prin syslog.

- Alegeți formatul: CEF sau un format structurat cheie-valoare.
- Folosiți TCP cu TLS acolo unde este posibil; UDP este disponibil, dar poate pierde mesaje.
- Livrarea are loc cel puțin o dată: după o întrerupere, exportul continuă de unde s-a oprit.
