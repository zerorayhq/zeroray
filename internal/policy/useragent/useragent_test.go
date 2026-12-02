package useragent

import (
	"go/build"
	"strings"
	"testing"
)

const (
	uaChromeWin   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	uaChromeMac   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"
	uaChromeLinux = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	uaChromeCrOS  = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	uaChromeAnd   = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36"
	uaChromeIOS   = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0.7339.101 Mobile/15E148 Safari/604.1"
	uaEdgeWin     = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.3485.54"
	uaEdgeAnd     = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36 EdgA/140.0.3485.54"
	uaEdgeIOS     = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/140.3485.54 Mobile/15E148 Safari/605.1.15"
	uaFirefoxLin  = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
	uaFirefoxWin  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
	uaFirefoxMac  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.6; rv:140.0) Gecko/20100101 Firefox/140.0"
	uaFirefoxAnd  = "Mozilla/5.0 (Android 15; Mobile; rv:140.0) Gecko/140.0 Firefox/140.0"
	uaFirefoxIOS  = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/140.0 Mobile/15E148 Safari/605.1.15"
	uaSafariMac   = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15"
	uaSafariIPad  = "Mozilla/5.0 (iPad; CPU OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
	uaOpera       = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 OPR/122.0.0.0"
	uaSamsung     = "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36"
	uaIE11        = "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko"
	uaCurl        = "curl/8.10.1"
	uaHeadless    = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/140.0.0.0 Safari/537.36"
	uaWinPhone    = "Mozilla/5.0 (Windows Phone 10.0; Android 6.0.1; Microsoft; Lumia 950) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/52.0.2743.116 Mobile Safari/537.36 Edge/15.15063"
)

// TestParseUserAgent covers browser and OS recognition from the User-Agent
// alone (FR-POL-02: browser, browser_min_version and os rules).
func TestParseUserAgent(t *testing.T) {
	for _, c := range []struct {
		name, ua, family string
		major            int
		os               string
	}{
		{"chrome windows", uaChromeWin, Chrome, 140, Windows},
		{"chrome macos", uaChromeMac, Chrome, 139, MacOS},
		{"chrome linux", uaChromeLinux, Chrome, 140, Linux},
		{"chrome chromeos", uaChromeCrOS, Chrome, 140, ChromeOS},
		{"chrome android", uaChromeAnd, Chrome, 140, Android},
		{"chrome ios", uaChromeIOS, Chrome, 140, IOS},
		{"edge windows", uaEdgeWin, Edge, 140, Windows},
		{"seamonkey not firefox", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0 SeaMonkey/2.53.18", "", 0, Windows},
		{"edge android", uaEdgeAnd, Edge, 140, Android},
		{"edge ios", uaEdgeIOS, Edge, 140, IOS},
		{"firefox linux", uaFirefoxLin, Firefox, 140, Linux},
		{"firefox windows", uaFirefoxWin, Firefox, 128, Windows},
		{"firefox macos", uaFirefoxMac, Firefox, 140, MacOS},
		{"firefox android", uaFirefoxAnd, Firefox, 140, Android},
		{"firefox ios", uaFirefoxIOS, Firefox, 140, IOS},
		{"safari macos", uaSafariMac, Safari, 18, MacOS},
		{"safari ipad", uaSafariIPad, Safari, 18, IOS},
		{"opera not recognized", uaOpera, "", 0, Windows},
		{"samsung not recognized", uaSamsung, "", 0, Android},
		{"ie11 not recognized", uaIE11, "", 0, Windows},
		{"curl", uaCurl, "", 0, ""},
		{"headless chrome", uaHeadless, "", 0, Linux},
		{"windows phone", uaWinPhone, Chrome, 52, ""},
		{"empty", "", "", 0, ""},
		{"garbage", "\x00\xff<script>", "", 0, ""},
		{"version without digits", "Mozilla/5.0 (X11; Linux x86_64) Firefox/abc", "", 0, Linux},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := Parse(c.ua, nil)
			check(t, r, c.family, c.major, c.os)
		})
	}
}

func check(t *testing.T, r Result, family string, major int, os string) {
	t.Helper()
	switch {
	case family == "" && r.Browser != nil:
		t.Errorf("browser = %+v, want not recognized", *r.Browser)
	case family != "" && r.Browser == nil:
		t.Errorf("browser not recognized, want %s %d", family, major)
	case family != "" && (r.Browser.Family != family || r.Browser.Major != major):
		t.Errorf("browser = %+v, want %s %d", *r.Browser, family, major)
	}
	if r.OS != os {
		t.Errorf("os = %q, want %q", r.OS, os)
	}
}

// TestParseClientHints: Client Hints win over the User-Agent when they name
// a brand or platform (ADR-0032, FR-POL-02).
func TestParseClientHints(t *testing.T) {
	for _, c := range []struct {
		name   string
		ua     string
		hints  map[string]string
		family string
		major  int
		os     string
	}{
		{"chrome reduced ua", uaChromeWin, map[string]string{
			"sec-ch-ua": `"Chromium";v="141", "Google Chrome";v="141", "Not?A_Brand";v="99"`, "sec-ch-ua-platform": `"Windows"`,
		}, Chrome, 141, Windows},
		{"edge brand wins", uaChromeWin, map[string]string{
			"sec-ch-ua": `"Microsoft Edge";v="140", "Chromium";v="140", "Not.A/Brand";v="24"`,
		}, Edge, 140, Windows},
		{"full version list preferred", uaChromeWin, map[string]string{
			"sec-ch-ua":                   `"Google Chrome";v="140"`,
			"sec-ch-ua-full-version-list": `"Google Chrome";v="142.0.7444.12", "Chromium";v="142.0.7444.12"`,
		}, Chrome, 142, Windows},
		{"edge without version not chrome", uaChromeWin, map[string]string{
			"sec-ch-ua": `"Microsoft Edge";v="", "Google Chrome";v="140", "Chromium";v="140"`,
		}, "", 0, Windows},
		{"opera brand not recognized", uaChromeWin, map[string]string{
			"sec-ch-ua": `"Opera";v="122", "Chromium";v="140", "Not)A;Brand";v="8"`,
		}, "", 0, Windows},
		{"chromium only not recognized", uaChromeLinux, map[string]string{
			"sec-ch-ua": `"Chromium";v="140", "Not A(Brand";v="24"`,
		}, "", 0, Linux},
		{"grease only falls back to ua", uaFirefoxLin, map[string]string{
			"sec-ch-ua": `"Not A(Brand";v="24"`,
		}, Firefox, 140, Linux},
		{"malformed brands fall back", uaFirefoxLin, map[string]string{
			"sec-ch-ua": `Chrome 140`,
		}, Firefox, 140, Linux},
		{"platform macos", uaChromeWin, map[string]string{"sec-ch-ua-platform": `"macOS"`}, Chrome, 140, MacOS},
		{"platform chrome os", uaChromeWin, map[string]string{"sec-ch-ua-platform": `"Chrome OS"`}, Chrome, 140, ChromeOS},
		{"platform android", uaChromeWin, map[string]string{"sec-ch-ua-platform": `"Android"`}, Chrome, 140, Android},
		{"platform linux", uaChromeWin, map[string]string{"sec-ch-ua-platform": `"Linux"`}, Chrome, 140, Linux},
		{"platform ios", uaChromeWin, map[string]string{"sec-ch-ua-platform": `"iOS"`}, Chrome, 140, IOS},
		{"platform unknown falls back", uaChromeMac, map[string]string{"sec-ch-ua-platform": `"Unknown"`}, Chrome, 139, MacOS},
		{"platform unquoted", uaChromeMac, map[string]string{"sec-ch-ua-platform": `Windows`}, Chrome, 139, Windows},
		{"hints without ua", "", map[string]string{
			"sec-ch-ua": `"Google Chrome";v="140"`, "sec-ch-ua-platform": `"Linux"`,
		}, Chrome, 140, Linux},
		{"chrome brand without version", uaFirefoxLin, map[string]string{"sec-ch-ua": `"Google Chrome"`}, "", 0, Linux},
		{"quoted comma in brand", uaChromeWin, map[string]string{"sec-ch-ua": `"Not,A Brand";v="8", "Google Chrome";v="140"`}, Chrome, 140, Windows},
		{"oversized hint ignored", uaFirefoxLin, map[string]string{"sec-ch-ua": strings.Repeat("x", 2000)}, Firefox, 140, Linux},
	} {
		t.Run(c.name, func(t *testing.T) {
			check(t, Parse(c.ua, c.hints), c.family, c.major, c.os)
		})
	}
}

func FuzzParse(f *testing.F) {
	f.Add(uaChromeWin, `"Google Chrome";v="140"`, `"Windows"`)
	f.Add(uaSafariMac, ``, ``)
	f.Fuzz(func(t *testing.T, ua, brands, platform string) {
		r := Parse(ua, map[string]string{"sec-ch-ua": brands, "sec-ch-ua-platform": platform})
		if r.Browser != nil && r.Browser.Major < 0 {
			t.Fatalf("negative major %d", r.Browser.Major)
		}
	})
}

// TestNoIOImports: the parser stays pure like the policy library (section 5.3).
func TestNoIOImports(t *testing.T) {
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, imp := range pkg.Imports {
		if imp != "strconv" && imp != "strings" {
			t.Errorf("useragent imports %s", imp)
		}
	}
}
