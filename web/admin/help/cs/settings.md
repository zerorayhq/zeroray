# Nastavení systému

Nastavení, která platí pro celou bránu, například doby trvání relací, interval opětovného vyhodnocení pravidel a doby uchovávání.

- Nastavení mohou měnit jen správci systému.
- Pokud nastavení mezitím uložil někdo jiný, budete dotázáni, které hodnoty ponechat.
- **Lhůta pro rozhodnutí o žádostech o přístup** určuje, jak dlouho žádost o přístup čeká na rozhodnutí, než vyprší (1 hodina až 7 dní).
- **Poskytovatel identit pro schvalovatele** je poskytovatel identit, přes kterého se správci musí přihlásit, aby mohli schvalovat nebo zamítat žádosti o přístup. *Nenastaveno* funguje jen tak dlouho, dokud přihlášení správců umožňuje právě jeden zapnutý poskytovatel identit; jakmile ho umožní druhý, nemůže nikdo rozhodovat, dokud jednoho nevyberete, proto ho vyberte, jakmile je nastaveno více poskytovatelů. Je-li vybraný poskytovatel vypnutý nebo nemá klienta pro správu, je každé rozhodnutí odmítnuto (upozorní na to varování) a žádný jiný poskytovatel jeho místo nezaujme. Vybraného poskytovatele nelze smazat; vypnout ho lze. Odvolání dočasných oprávnění se to netýká.
