# Endpoint webhook

Un endpoint webhook è un sistema esterno a cui una regola webhook chiede un verdetto.

- Definisci l'URL, il timeout e per quanto tempo un verdetto resta in cache.
- Il sistema esterno può anche inviare di sua iniziativa i cambiamenti di verdetto; questi hanno effetto sulle sessioni attive.
- Se l'endpoint non risponde in tempo, la regola resta in sospeso e la policy decide senza di essa.
