# Nahrávky

Relace k aplikacím RDP, VNC, SSH a telnet se nahrávají, pokud to vyžaduje režim nahrávání aplikace.

## Hledání nahrávky

- Filtrujte podle aplikace, ID uživatele, ID relace a časového rozsahu a zvolte **Použít filtry**. **Obnovit** znovu zobrazí všechny nahrávky.
- Filtry jsou součástí adresy stránky: filtrovaný seznam si můžete uložit do záložek nebo sdílet a tlačítkem Zpět v prohlížeči se vrátit k dřívějšímu hledání.
- V seznamu vyberte uživatele nebo aplikaci, abyste viděli jen jejich nahrávky.
- Ze záznamu v auditním záznamu vede **Otevřít nahrávku** přímo na nahrávku dané relace, v okamžiku záznamu.

## Přehrávání

- **Spustit přehrávání** načte nahrávku. Odkaz nikdy sám přehrávání nespustí.
- Pozastavte, přeskakujte posuvníkem a měňte rychlost (0,5× až 8×).
- **Události** uvádí okamžiky nalezené v nahrávce: začátek a konec relace, změny velikosti obrazovky, vstup z klávesnice, kliknutí myší, přenosy přes schránku a souborů, chyby a období bez aktivity. Výběrem události na ni přeskočíte, případně použijte **Předchozí událost** a **Další událost**. Napsaný text se v seznamu nezobrazuje.
- **Přeskakovat období nečinnosti** přeskočí úseky 10 sekund a delší bez změn obrazovky nebo vstupu.
- Klávesnice, když je přehrávač aktivní: mezerník nebo K spustí nebo pozastaví přehrávání, šipky vlevo a vpravo posunou o 5 sekund, Shift se šipkou přejde na předchozí nebo další událost, Home a End přejdou na začátek a konec.
- **Odkaz na tuto pozici** dává adresu, která otevře nahrávku v aktuálním čase.

## Auditní stopa

- **Související** odkazuje na auditní události relace během nahrávání, na všechny události relace, na přehrání a exporty této nahrávky a na událost, která ukotvuje její integritu.

## Pravidla

- **Exportovat** stáhne soubor nahrávky.
- Každé přehrání a export se audituje. Nahrávky mohou otevřít jen auditoři a správci systému.
- Nahrávky se automaticky mažou po uplynutí doby uchovávání (výchozí 90 dní); ruční smazání se audituje.
