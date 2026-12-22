# Aplikace

Aplikace je interní webový cíl nebo cíl vzdálené plochy, ke kterému se uživatelé dostanou přes bránu.

- **Správci systému** určují, kam aplikace vede: adresu, protokol a skupinu Rayů.
- **Správci pravidel** přiřazují pravidlo, které rozhoduje, kdo ji smí používat.
- Aplikace bez povolujícího pravidla je pro uživatele nedostupná a neviditelná (výchozí zákaz).
- U RDP, VNC, SSH a telnetu lze nastavit režim nahrávání: vypnuto, zapnuto nebo povinné. V režimu *povinné* se relace, kterou nelze nahrávat, nespustí.

Změna cílového hostitele smaže uložené přihlašovací údaje aplikace.

Položku označenou **Spravuje** *nástroj* udržuje v souladu tento nástroj, například operátor pro Kubernetes; vedle je zobrazen identifikátor nástroje. Trvalé změny provádějte v nástroji: jeho příští synchronizace přepíše změny provedené zde, proto se administrační rozhraní před uložením nebo smazáním takové položky zeptá na potvrzení. Označení, jehož nástroj už neexistuje, lze odstranit nebo předat jinému nástroji jen přes Admin API, ne v administračním rozhraní.

U operátoru pro Kubernetes má identifikátor tvar *instance*/*jmenný prostor*/*kind*/*název* vlastního prostředku, který položku deklaruje (u ClusterAccessPolicy je jmenný prostor prázdný), a upozornění na stránce položky tento vlastní prostředek jmenuje; u poskytovatele OpenTofu je to `managed_by_id` jeho konfigurace.
