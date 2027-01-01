# Registrační tokeny

Registrační token umožní novému Raye jednou se připojit ke skupině Rayů.

- Token se zobrazí jen jednou, hned po vytvoření. Ihned ho zkopírujte do konfigurace Raye.
- U nového tokenu dialog ukáže i jeho připnutí CA. U tokenu pro Ray předejte řádek `ZERORAY_ENROLLMENT_CA_FINGERPRINTS=...` Rayi jako proměnnou prostředí spolu s tokenem: verze Raye, která podporuje připnutí CA, pak při registraci důvěřuje jen těmto certifikačním autoritám. U tokenu datové roviny je připnutí pro připojení otiskem kořene, který nyní podepisuje, tedy hodnotou `dataplane.edge.joinCAFingerprint`; během rotace kořene změňte připnutí na nový kořen dříve, než bude starý kořen vyřazen (viz `docs/operations/certificates.md`). Připnutí je veřejné a zůstává vidět na stránce tokenu. Tokeny ze starší řídicí roviny připnutí nemají.
- Token vyprší po uplynutí doby platnosti a spotřebuje se první úspěšnou registrací.
- Token, který už nepotřebujete, smažte.
