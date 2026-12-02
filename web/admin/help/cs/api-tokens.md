# API tokeny

API tokeny umožňují skriptům a dalším systémům používat Admin API s jednou ze tří rolí správce.

- Hodnota tokenu se zobrazí jen jednou, hned po vytvoření. Uložte ji do úložiště tajných údajů.
- Vytvoření tokenu je přidělení role správce a audituje se včetně autora a role.
- Každá změna provedená tokenem se audituje a připíše tokenu.
- Smazáním tokenu ho odvoláte.
