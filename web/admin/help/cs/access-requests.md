# Žádosti o přístup

Uživatelé portálu mohou požádat o časově omezený přístup k aplikaci, jejíž pravidlo obsahuje podmínku **Dočasný přístup**. Každá žádost uvádí dobu a zdůvodnění.

- Seznam se otevře s čekajícími žádostmi; nahoře je ta s nejbližší lhůtou pro rozhodnutí. Před seřazením se načte celá fronta čekajících žádostí, nejvýše 1 000 žádostí; čeká-li jich více, upozornění řekne, že seznam není úplný; zužte ho filtry. U jiného stavu jsou nahoře nejnovější žádosti. Odznak v navigaci ukazuje, kolik žádostí čeká.
- **Schválit** udělí přístup od teď na požadovanou dobu. Můžete ji zkrátit (nejméně na 15 minut), nikdy prodloužit. Všechna ostatní pravidla, například druhý faktor nebo časové okno, při otevření aplikace dál platí.
- **Zamítnout** žádost ukončí. Nepovinný komentář uživatel uvidí v portálu.
- Nikdo nerozhoduje o své vlastní žádosti, ani pod jiným přihlášením: u vašich žádostí tlačítka chybějí. Správce, jehož přihlášení neposkytuje identifikátor osoby, nemůže rozhodovat.
- Schválení a zamítnutí správci přicházejí jen přes jednoho poskytovatele identit, **poskytovatele identit pro schvalovatele** (nastavení systému). Když upozornění nad seznamem říká, že o žádostech nemůžete rozhodovat, uvádí důvod: nelze určit poskytovatele identit pro schvalovatele (přihlášení správců umožňuje více poskytovatelů a žádný není vybrán, nebo je vybraný vypnutý či nemá klienta pro správu), přihlásili jste se přes jiného poskytovatele (přihlaste se přes poskytovatele identit pro schvalovatele; jeho název se zobrazí, pokud vaše role smí číst poskytovatele identit), nebo vaše přihlášení neposkytuje identifikátor osoby. Tlačítka pro rozhodnutí pak chybějí u všech žádostí.
- Žádost, o které nikdo nerozhodne, ve své lhůtě vyprší (Nastavení systému).
- Komentáře a zdůvodnění se zapisují do auditního záznamu a exportují do SIEM; nezadávejte tajemství.
- O žádostech rozhodují správci pravidel a schvalovatelé přístupu. Správci systému a auditoři je mohou jen prohlížet.
