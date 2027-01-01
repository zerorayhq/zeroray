# Registrační tokeny

Registrační token umožní novému Raye jednou se připojit ke skupině Rayů.

- Token se zobrazí jen jednou, hned po vytvoření. Ihned ho zkopírujte do konfigurace Raye.
- U nového tokenu dialog ukáže i jeho připnutí CA. U tokenu pro Ray zkopírujte řádek `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` do prostředí Raye vedle tokenu: Ray pak při registraci přijme jen tyto certifikační autority. U tokenu datové roviny je připnutí pro připojení hodnotou `dataplane.edge.joinCAFingerprint`. Připnutí je veřejné a zůstává vidět na stránce tokenu. Tokeny ze starší řídicí roviny připnutí nemají.
- Token vyprší po uplynutí doby platnosti a spotřebuje se první úspěšnou registrací.
- Token, který už nepotřebujete, smažte.
