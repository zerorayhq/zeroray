# ADR-0057: Additional UI languages (Italian, Russian, Bulgarian, Czech, Romanian for Moldova)

- **Status:** accepted (owner request, 2026-11-27)
- **Date:** 2026-11-27
- **Workstream:** WS7 (admin UI, UI kit), with WS8 (portal) and WS4 (data plane pages)
- **Issue:** #155 (under feature-request tracking issue #149)

## Context

FR-UI-01 says the portal, the admin UI and the online help are complete in English and German, and that no
other language ships in version 1. That followed the owner's decision of 2026-11-23 ("UI DE + EN only").

On 2026-11-27 the owner asked for Italian, Russian, Bulgarian, Czech and Moldovan localizations as well. This
replaces the earlier decision.

"Moldovan" is the name used in Moldova for the Romanian language. It has no separate written standard in the
Latin script, and the BCP 47 tag `mo` is deprecated in favour of `ro`. The localization is therefore Romanian
as used in Moldova, with the tag `ro-MD`.

## Decision

1. **Seven UI languages.** The portal, the admin UI and the admin help ship in English (`en`), German (`de`),
   Italian (`it`), Russian (`ru`), Bulgarian (`bg`), Czech (`cs`) and Romanian for Moldova (`ro-MD`). English
   stays the source language and the fallback.
2. **Same completeness rules for every language.** Every catalog is typed against the English keys, so a
   missing or extra key fails the type check and the build. The catalog tests compare placeholders and empty
   values for every language, and `web/admin/scripts/check-help.mjs` fails the build when a help page is
   missing in any language.
3. **Language tags.** The language values are BCP 47 tags and are used unchanged for the html `lang`
   attribute, `Accept-Language` and the help folder names (`web/admin/help/<tag>/`). Browser detection maps a
   primary subtag to a shipped language: `ro` and the retired `mo` map to `ro-MD`; anything not shipped falls
   back to English. A stored user choice still wins.
4. **Language names.** The language switch shows each language under its own name (English, Deutsch,
   Italiano, Русский, Български, Čeština, Română (Moldova)), not translated into the current UI language.
   The former catalog keys for language names are removed.
5. **Administrator-written texts stay EN and DE.** The recording notice is written by an administrator in
   English and German (IF-6 settings `recording_notice.en` and `.de`). Users with another UI language see the
   English notice. Adding more notice languages would change the contract (`api/`) and is left to a separate
   `contract-change` issue if the owner wants it.
6. **Plural forms.** Czech, Russian and Romanian need more plural forms than English, German, Italian and Bulgarian.
   Catalog strings with a count use a small subset of ICU MessageFormat,
   `{count, plural, one {# entry} few {# entries} other {# entries}}`, and the UI kit picks the form with
   `Intl.PluralRules` for the UI language. Form bodies hold plain text and `#` only. The catalog tests fail
   when a plural block lacks `other` or a form the language uses for whole numbers (for example `few` in
   Czech, Russian and Romanian). The portal has no count strings today; it adopts the same syntax when it
   gets one.
7. **Server-rendered pages.** The data plane's plain error and access-denied pages (WS4) follow
   `Accept-Language` for all seven languages, with English as the fallback.
8. **Out of scope.**
   - The project ships no Keycloak login theme. Keycloak's own login pages use Keycloak's built-in message
     bundles; enabling realm internationalization in the demo realm is a WS0/WS12 follow-up.
   - The remote client's on-screen keyboard keeps its English (US) and German layouts; other languages use the
     English layout. Additional layouts are a WS6 follow-up.
   - Product documentation under `docs/` stays in English.

## Proposed specification wording

The coordinator applies this to the specification (orchestrator-owned):

- FR-UI-01: "Portal, admin UI and online help are complete in English, German, Italian, Russian, Bulgarian,
  Czech and Romanian (Moldova, `ro-MD`). English is the fallback language."
- Section 5.8 and the WS7 acceptance criteria: replace "in English and German" / "in either language" with
  "in every shipped language (FR-UI-01)".

## Consequences

- Every new UI string and help page now needs seven texts. The build enforces it, so a feature MR that adds a
  string must add all translations.
- Translations were written for this change without a professional review. Native-speaker review of the
  `it`, `ru`, `bg`, `cs` and `ro-MD` catalogs and help pages is recommended before a release to customers in
  those markets.
- The admin bundle grows by five catalogs and five help sets, about 70 kB gzipped. All languages load with
  the bundle; splitting catalogs per language can come later if the size matters.
