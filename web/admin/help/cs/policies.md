# Pravidla

Pravidlo je strom podmínek spojených pomocí **všechny** (A), **kterákoli** (NEBO) a **ne**. Dílčí pravidla jsou znovu použitelné stromy, na které odkazují jiná pravidla.

- Strom sestavte v zobrazení **Strom** nebo upravte dokument přímo v zobrazení **JSON**. Neplatné stromy nelze uložit; problém se zobrazí u příslušného uzlu.
- Typy podmínek: uživatel, skupina, prohlížeč, minimální verze prohlížeče, operační systém, rozsah dat, týdenní časové okno, země, rozsahy IP a webhook.
- **Zkušební vyhodnocení** vyhodnotí pravidlo pro popsaného uživatele a kontext a označí, které podmínky platily, neplatily nebo čekají.
- **Verze** uchovávají dřívější revize, abyste je mohli porovnat.
- Změny se do aktivních relací promítnou do 10 sekund; relace, která už není povolena, skončí.

Pokud pravidlo mezitím uložil někdo jiný, budete dotázáni, jak obě verze sloučit.

- Podmínka **Dočasný přístup** platí, dokud má uživatel schválené dočasné oprávnění, a umožní oprávněným uživatelům požádat o přístup v portálu. **Nejdelší doba** omezuje žádost (výchozí 8 hodin, nejvýše 720). Zkušební vyhodnocení může předpokládat aktivní oprávnění a ukáže, zda by uživatel mohl o přístup požádat.

Položku označenou **Spravuje** *nástroj* udržuje v souladu tento nástroj, například operátor pro Kubernetes; vedle je zobrazen identifikátor nástroje. Trvalé změny provádějte v nástroji: jeho příští synchronizace přepíše změny provedené zde, proto se administrační rozhraní před uložením nebo smazáním takové položky zeptá na potvrzení. Označení, jehož nástroj už neexistuje, lze odstranit nebo předat jinému nástroji jen přes Admin API, ne v administračním rozhraní.

U operátoru pro Kubernetes má identifikátor tvar *instance*/*jmenný prostor*/*kind*/*název* vlastního prostředku, který položku deklaruje (u ClusterAccessPolicy je jmenný prostor prázdný), a upozornění na stránce položky tento vlastní prostředek jmenuje; u poskytovatele OpenTofu je to `managed_by_id` jeho konfigurace.
