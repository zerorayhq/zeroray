# Puncte finale webhook

Un punct final webhook este un sistem extern căruia o regulă webhook îi cere un verdict.

- Definiți URL-ul, timpul de așteptare și cât timp este păstrat în cache un verdict.
- Sistemul extern poate trimite și singur modificări ale verdictului; acestea se aplică sesiunilor active.
- Dacă punctul final nu răspunde la timp, regula rămâne în așteptare, iar politica decide fără ea.
