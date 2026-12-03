# Dočasná oprávnění

Schválená žádost o přístup vytvoří dočasné oprávnění: uživatel smí aplikaci používat od schválení do konce oprávnění. Nahoře jsou aktivní oprávnění, která skončí nejdříve.

- Dokud je oprávnění aktivní, podmínka **Dočasný přístup** v pravidle aplikace pro tohoto uživatele platí. Oprávnění nikdy nepřebije ostatní podmínky pravidla.
- **Odvolat** oprávnění okamžitě ukončí. Zadejte důvod; zapíše se do auditního záznamu. Relace, které na oprávnění závisí, se zavřou do 10 sekund; přístup, který má uživatel i bez něj, zůstane. Důvod může mít nejvýše 500 znaků.
- Oprávnění skončí samo ve svém konečném čase. Prodloužit ho nelze; uživatel místo toho podá novou žádost.
- Oprávnění mohou odvolávat správci pravidel a schvalovatelé přístupu. Správci systému a auditoři je mohou jen prohlížet.
