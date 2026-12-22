# Skupiny Rayů

Skupina Rayů je sada Rayů ve stejném segmentu sítě. Aplikace jsou dostupné přes skupinu, takže provoz může přenášet kterýkoli funkční Ray v ní.

- Pro redundanci dejte do skupiny alespoň dva Raye.
- Skupinu, kterou používají aplikace, nelze smazat.

Položku označenou **Spravuje** *nástroj* udržuje v souladu tento nástroj, například operátor pro Kubernetes; vedle je zobrazen identifikátor nástroje. Trvalé změny provádějte v nástroji: jeho příští synchronizace přepíše změny provedené zde, proto se administrační rozhraní před uložením nebo smazáním takové položky zeptá na potvrzení. Označení, jehož nástroj už neexistuje, lze odstranit nebo předat jinému nástroji jen přes Admin API, ne v administračním rozhraní.

U operátoru pro Kubernetes má identifikátor tvar *instance*/*jmenný prostor*/*kind*/*název* vlastního prostředku, který položku deklaruje (u ClusterAccessPolicy je jmenný prostor prázdný), a upozornění na stránce položky tento vlastní prostředek jmenuje; u poskytovatele OpenTofu je to `managed_by_id` jeho konfigurace.
