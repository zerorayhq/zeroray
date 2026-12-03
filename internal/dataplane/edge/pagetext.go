//nolint:misspell // translated UI text
package edge

import (
	"regexp"
	"strings"
)

// Languages of the server-rendered error and access-denied pages, in the
// order of the text arrays below (FR-UI-01, ADR-0057). English is the
// fallback; Moldovan is Romanian as used in Moldova (ro-MD).
var pageLanguages = [7]string{"en", "de", "it", "ru", "bg", "cs", "ro-MD"}

// pagePrimary maps a primary language subtag to its index in pageLanguages;
// "mo" is the retired tag for Moldovan.
var pagePrimary = map[string]int{"en": 0, "de": 1, "it": 2, "ru": 3, "bg": 4, "cs": 5, "ro": 6, "mo": 6}

// pageLanguage picks the page language from an Accept-Language header: the
// first listed language that ships, skipping entries with q=0, else English.
func pageLanguage(header string) int {
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(part, ";")
		if refused(fields[1:]) {
			continue
		}
		primary, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(fields[0])), "-")
		if i, ok := pagePrimary[primary]; ok {
			return i
		}
	}
	return 0
}

// zeroQuality matches a qvalue of zero in the RFC 9110 grammar: "0"
// optionally followed by "." and up to three zeros.
var zeroQuality = regexp.MustCompile(`^0(\.0{0,3})?$`)

// refused reports whether the parameters of one Accept-Language entry carry
// a quality of zero (q=0, Q=0.000 and so on), wherever q appears among them
// and in any letter case. A malformed qvalue (empty, "q=.", "q=00") does not
// refuse the entry.
func refused(params []string) bool {
	for _, p := range params {
		name, value, ok := strings.Cut(strings.TrimSpace(p), "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "q") {
			return zeroQuality.MatchString(strings.TrimSpace(value))
		}
	}
	return false
}

var deniedTitle = [7]string{"Access denied", "Zugriff verweigert", "Accesso negato", "Доступ запрещён", "Достъпът е отказан", "Přístup odepřen", "Acces refuzat"}

// signInAgain labels the link of the second-factor denial to
// /.zeroray/login?prompt=login (FR-IDN-04), as the portal's
// denied.signInAgain.
var signInAgain = [7]string{"Sign in again", "Erneut anmelden", "Accedi di nuovo", "Войти снова", "Влезте отново", "Přihlásit se znovu", "Autentificați-vă din nou"}

var errorTitle = [7]string{"Error", "Fehler", "Errore", "Ошибка", "Грешка", "Chyba", "Eroare"}

var deniedText = map[string][7]string{
	// FR-IDN-04: the policy denied only because the login used no
	// second factor. On an application host the denied page links to
	// /.zeroray/login?prompt=login (ADR-0065); the portal's own denied
	// page links to /auth/start?prompt=login.
	"second_factor_required": {
		"Your sign-in did not use a second factor. Sign in again with your security key or one-time code.",
		"Bei Ihrer Anmeldung wurde kein zweiter Faktor verwendet. Melden Sie sich erneut mit Ihrem Sicherheitsschlüssel oder einem Einmalcode an.",
		"Il tuo accesso non ha usato un secondo fattore. Accedi di nuovo con la tua chiave di sicurezza o un codice monouso.",
		"При входе не использовался второй фактор. Войдите снова с ключом безопасности или одноразовым кодом.",
		"При влизането ви не е използван втори фактор. Влезте отново с ключа си за сигурност или с еднократен код.",
		"Při přihlášení nebyl použit druhý faktor. Přihlaste se znovu pomocí bezpečnostního klíče nebo jednorázového kódu.",
		"La autentificare nu ați folosit un al doilea factor. Autentificați-vă din nou cu cheia de securitate sau cu un cod unic.",
	},
	"policy_denied": {
		"You are not allowed to open this application.",
		"Sie dürfen diese Anwendung nicht öffnen.",
		"Non sei autorizzato ad aprire questa applicazione.",
		"Вам не разрешено открывать это приложение.",
		"Нямате право да отворите това приложение.",
		"Tuto aplikaci nemáte povoleno otevřít.",
		"Nu aveți permisiunea de a deschide această aplicație.",
	},
	"pending": {
		"Your access is being checked. This page retries automatically.",
		"Ihr Zugriff wird geprüft. Diese Seite wird automatisch neu geladen.",
		"Il tuo accesso è in fase di verifica. Questa pagina riprova automaticamente.",
		"Ваш доступ проверяется. Страница обновится автоматически.",
		"Достъпът ви се проверява. Тази страница опитва отново автоматично.",
		"Váš přístup se ověřuje. Stránka to automaticky zkusí znovu.",
		"Accesul dumneavoastră este verificat. Această pagină reîncearcă automat.",
	},
	"no_policy": {
		"This application is not available to you.",
		"Diese Anwendung steht Ihnen nicht zur Verfügung.",
		"Questa applicazione non è disponibile per te.",
		"Это приложение вам недоступно.",
		"Това приложение не е достъпно за вас.",
		"Tato aplikace pro vás není dostupná.",
		"Această aplicație nu vă este disponibilă.",
	},
	"policy_invalid": {
		"This application is not available because of a configuration problem.",
		"Diese Anwendung ist wegen eines Konfigurationsproblems nicht verfügbar.",
		"Questa applicazione non è disponibile a causa di un problema di configurazione.",
		"Это приложение недоступно из-за проблемы с конфигурацией.",
		"Това приложение не е достъпно поради проблем с конфигурацията.",
		"Tato aplikace není dostupná kvůli problému v konfiguraci.",
		"Această aplicație nu este disponibilă din cauza unei probleme de configurare.",
	},
	"application_disabled": {
		"This application is disabled.",
		"Diese Anwendung ist deaktiviert.",
		"Questa applicazione è disattivata.",
		"Это приложение отключено.",
		"Това приложение е деактивирано.",
		"Tato aplikace je vypnutá.",
		"Această aplicație este dezactivată.",
	},
	"context_changed": {
		"Your network or browser changed. Please open the application again.",
		"Ihr Netzwerk oder Browser hat sich geändert. Bitte öffnen Sie die Anwendung erneut.",
		"La tua rete o il tuo browser sono cambiati. Apri di nuovo l'applicazione.",
		"Ваша сеть или браузер изменились. Откройте приложение снова.",
		"Мрежата или браузърът ви се промениха. Моля, отворете приложението отново.",
		"Vaše síť nebo prohlížeč se změnily. Otevřete prosím aplikaci znovu.",
		"Rețeaua sau browserul dumneavoastră s-au schimbat. Deschideți din nou aplicația.",
	},
	"error": {
		"Access could not be checked. Please try again later.",
		"Der Zugriff konnte nicht geprüft werden. Bitte versuchen Sie es später erneut.",
		"Impossibile verificare l'accesso. Riprova più tardi.",
		"Не удалось проверить доступ. Повторите попытку позже.",
		"Достъпът не можа да бъде проверен. Моля, опитайте отново по-късно.",
		"Přístup se nepodařilo ověřit. Zkuste to prosím později.",
		"Accesul nu a putut fi verificat. Încercați din nou mai târziu.",
	},
}

var errorText = map[string][7]string{
	"handoff_binding_mismatch": {
		"The sign-in link was opened in another browser or its sign-in data is missing. Please open the application again.",
		"Der Anmeldelink wurde in einem anderen Browser geöffnet oder seine Anmeldedaten fehlen. Bitte öffnen Sie die Anwendung erneut.",
		"Il link di accesso è stato aperto in un altro browser oppure mancano i suoi dati di accesso. Apri di nuovo l'applicazione.",
		"Ссылка для входа открыта в другом браузере или её данные входа отсутствуют. Откройте приложение снова.",
		"Връзката за вход е отворена в друг браузър или данните ѝ за вход липсват. Моля, отворете приложението отново.",
		"Přihlašovací odkaz byl otevřen v jiném prohlížeči nebo chybí jeho přihlašovací údaje. Otevřete prosím aplikaci znovu.",
		"Linkul de autentificare a fost deschis în alt browser sau datele sale de autentificare lipsesc. Deschideți din nou aplicația.",
	},
	"ticket_invalid": {
		"The sign-in link has expired. Please open the application again from the portal.",
		"Der Anmeldelink ist abgelaufen. Bitte öffnen Sie die Anwendung erneut über das Portal.",
		"Il link di accesso è scaduto. Apri di nuovo l'applicazione dal portale.",
		"Срок действия ссылки для входа истёк. Откройте приложение снова из портала.",
		"Връзката за вход е изтекла. Моля, отворете приложението отново от портала.",
		"Platnost přihlašovacího odkazu vypršela. Otevřete prosím aplikaci znovu z portálu.",
		"Linkul de autentificare a expirat. Deschideți din nou aplicația din portal.",
	},
	// FR-IDN-04: /.zeroray/login was called with a prompt other than login.
	"prompt_invalid": {
		"The sign-in link is not valid. Open the application again.",
		"Der Anmeldelink ist ungültig. Öffnen Sie die Anwendung erneut.",
		"Il link di accesso non è valido. Apri di nuovo l'applicazione.",
		"Ссылка для входа недействительна. Откройте приложение снова.",
		"Връзката за вход е невалидна. Отворете приложението отново.",
		"Přihlašovací odkaz je neplatný. Otevřete aplikaci znovu.",
		"Linkul de autentificare nu este valid. Deschideți din nou aplicația.",
	},
	"controlplane_unavailable": {
		"The service is temporarily unavailable. Please try again later.",
		"Der Dienst ist vorübergehend nicht verfügbar. Bitte versuchen Sie es später erneut.",
		"Il servizio è temporaneamente non disponibile. Riprova più tardi.",
		"Сервис временно недоступен. Повторите попытку позже.",
		"Услугата е временно недостъпна. Моля, опитайте отново по-късно.",
		"Služba je dočasně nedostupná. Zkuste to prosím později.",
		"Serviciul este temporar indisponibil. Încercați din nou mai târziu.",
	},
	"target_unreachable": {
		"The application cannot be reached right now.",
		"Die Anwendung ist zurzeit nicht erreichbar.",
		"Al momento l'applicazione non è raggiungibile.",
		"Приложение сейчас недоступно.",
		"Приложението в момента е недостъпно.",
		"Aplikace je momentálně nedostupná.",
		"Aplicația nu poate fi accesată în prezent.",
	},
	// FR-IDN-04: a prompt=login login came back without a new
	// authentication at the identity provider.
	"reauthentication_failed": {
		"The identity provider did not ask you to sign in again. Close the browser and try again, or contact your administrator.",
		"Der Identitätsanbieter hat Sie nicht erneut zur Anmeldung aufgefordert. Schließen Sie den Browser und versuchen Sie es erneut, oder wenden Sie sich an Ihren Administrator.",
		"Il provider di identità non ti ha chiesto di accedere di nuovo. Chiudi il browser e riprova oppure contatta l'amministratore.",
		"Поставщик удостоверений не запросил повторный вход. Закройте браузер и повторите попытку или обратитесь к администратору.",
		"Доставчикът на самоличност не поиска да влезете отново. Затворете браузъра и опитайте отново или се свържете с администратора.",
		"Poskytovatel identity si nevyžádal nové přihlášení. Zavřete prohlížeč a zkuste to znovu, nebo se obraťte na správce.",
		"Furnizorul de identitate nu v-a cerut să vă autentificați din nou. Închideți browserul și încercați din nou sau contactați administratorul.",
	},
	"request_too_large": {
		"The request is too large for this application.",
		"Die Anfrage ist für diese Anwendung zu groß.",
		"La richiesta è troppo grande per questa applicazione.",
		"Запрос слишком велик для этого приложения.",
		"Заявката е твърде голяма за това приложение.",
		"Požadavek je pro tuto aplikaci příliš velký.",
		"Cererea este prea mare pentru această aplicație.",
	},
	"error": {
		"Something went wrong.",
		"Etwas ist schiefgelaufen.",
		"Si è verificato un problema.",
		"Что-то пошло не так.",
		"Нещо се обърка.",
		"Něco se pokazilo.",
		"Ceva nu a funcționat.",
	},
}
