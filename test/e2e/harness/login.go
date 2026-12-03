package harness

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// LoginOptions configures an API-level login through the identity provider.
type LoginOptions struct {
	PortalURL string // portal origin
	IdPID     string // optional; empty lets the portal pick the only provider
	User      User
	TOTP      *TOTPStore
	Now       func() time.Time
	Sleep     func(time.Duration)
}

// Login runs flow A steps 1 to 3 (section 4.3) with b: it starts the login on
// the portal, completes the identity provider's forms (password, TOTP
// enrollment on first login, TOTP code) and returns once the browser is back
// on the portal host with a session.
//
// The form handling follows the field names of Keycloak's login pages
// (username, password, otp, totp, totpSecret), which the simulated identity
// provider of package sim uses as well.
func Login(ctx context.Context, b *Browser, o LoginOptions) error {
	o = o.withClock(ctx)
	portal, err := url.Parse(o.PortalURL)
	if err != nil {
		return err
	}
	q := url.Values{"return_to": {o.PortalURL + "/api/portal/v1/me"}}
	if o.IdPID != "" {
		q.Set("idp", o.IdPID)
	}
	page, err := b.Get(ctx, o.PortalURL+"/api/portal/v1/auth/start?"+q.Encode())
	if err != nil {
		return fmt.Errorf("start login: %w", err)
	}
	page, err = idpForms(ctx, b, page, portal.Hostname(), o)
	if err != nil {
		return err
	}
	if page.Status != 200 {
		return fmt.Errorf("login ended on %s with status %d", page.URL.Path, page.Status)
	}
	return nil
}

// withClock fills in Now and Sleep.
func (o LoginOptions) withClock(ctx context.Context) LoginOptions {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Sleep == nil {
		// Waiting for the next TOTP period ends with ctx, so a login never
		// outlives its deadline.
		o.Sleep = func(d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
			}
		}
	}
	return o
}

// idpForms completes the identity provider's forms that start with page
// until the browser is back on home and returns that page.
func idpForms(ctx context.Context, b *Browser, page *Page, home string, o LoginOptions) (*Page, error) {
	otpRetried := false
	lastKind := ""
	for step := 0; step < 8; step++ {
		if strings.EqualFold(page.URL.Hostname(), home) {
			return page, nil
		}
		f, err := firstPostForm(page)
		if err != nil {
			return nil, fmt.Errorf("identity provider page %s (status %d): %w", page.URL.Redacted(), page.Status, err)
		}
		vals := f.values
		switch {
		case f.has("username") && f.has("password"):
			if lastKind == "password" {
				return nil, errors.New("identity provider rejected the user name or password")
			}
			vals.Set("username", o.User.Username)
			vals.Set("password", o.User.Password)
			f.kind = "password"
		case f.has("totpSecret") && f.has("totp"):
			// First login: CONFIGURE_TOTP required action. Enroll with the
			// secret the page offers and keep it for later logins.
			secret := SecretFromSetupForm(vals.Get("totpSecret"))
			code, err := o.TOTP.Code(o.User.Username, secret, o.Now, o.Sleep)
			if err != nil {
				return nil, err
			}
			if err := o.TOTP.Put(o.User.Username, secret); err != nil {
				return nil, fmt.Errorf("store TOTP secret: %w", err)
			}
			vals.Set("totp", code)
			if f.has("userLabel") {
				vals.Set("userLabel", "zeroray-e2e")
			}
			f.kind = "totp-setup"
		case f.has("otp"):
			secret, ok := o.TOTP.Secret(o.User.Username)
			if !ok {
				return nil, fmt.Errorf("user %s already has TOTP enrolled but the TOTP file holds no secret for it", o.User.Username)
			}
			if lastKind == "otp" {
				if otpRetried {
					return nil, errors.New("identity provider rejected the TOTP code twice")
				}
				otpRetried = true
				// A rejected code is usually one used in this period already.
				o.Sleep(time.Duration(30-o.Now().Unix()%30)*time.Second + 200*time.Millisecond)
			}
			code, err := o.TOTP.Code(o.User.Username, secret, o.Now, o.Sleep)
			if err != nil {
				return nil, err
			}
			vals.Set("otp", code)
			f.kind = "otp"
		default:
			return nil, fmt.Errorf("unexpected identity provider form at %s", page.URL.Redacted())
		}
		lastKind = f.kind
		page, err = b.PostForm(ctx, f.action, vals)
		if err != nil {
			return nil, fmt.Errorf("submit %s form: %w", f.kind, err)
		}
	}
	return nil, errors.New("login did not return from the identity provider")
}

type form struct {
	action string
	values url.Values
	fields map[string]bool
	kind   string
}

func (f *form) has(name string) bool { return f.fields[name] }

// firstPostForm returns the first form with method post on the page, with
// its action resolved against the page URL and the values of its inputs.
func firstPostForm(p *Page) (*form, error) {
	doc, err := html.Parse(strings.NewReader(p.Body))
	if err != nil {
		return nil, err
	}
	var found *form
	var walk func(n *html.Node, cur *form)
	walk = func(n *html.Node, cur *form) {
		if found != nil && cur == nil {
			return
		}
		if n.Type == html.ElementNode {
			switch n.Data {
			case "form":
				if found == nil && strings.EqualFold(attr(n, "method"), "post") {
					action, err := p.URL.Parse(attr(n, "action"))
					if err == nil {
						found = &form{action: action.String(), values: url.Values{}, fields: map[string]bool{}}
						for c := n.FirstChild; c != nil; c = c.NextSibling {
							walk(c, found)
						}
						return
					}
				}
			case "input", "textarea", "select":
				if cur != nil {
					if name := attr(n, "name"); name != "" {
						cur.fields[name] = true
						typ := strings.ToLower(attr(n, "type"))
						if (typ != "checkbox" && typ != "radio" && typ != "submit") || hasAttr(n, "checked") {
							cur.values.Set(name, attr(n, "value"))
						}
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, cur)
		}
	}
	walk(doc, nil)
	if found == nil {
		return nil, errors.New("no form on the page")
	}
	return found, nil
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func hasAttr(n *html.Node, key string) bool {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return true
		}
	}
	return false
}
