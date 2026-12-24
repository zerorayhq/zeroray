// Command recordsession makes one recorded remote session on a live
// installation, for the backup and restore drill of the single-node
// installation in the nightly workflow (deploy/ci/nightly/single-node.sh
// record-session, issue #261, FR-REC-01, FR-REC-03, NFR-OPS-02). The k3d
// drill replays a recording that the feature tour made in a browser; the
// single-node job runs its drill before its tour, whose scope makes no
// recording, so this command plays the part of the remote client instead.
//
// It logs the user in through the identity provider (password, and TOTP
// enrollment on the first login, test/e2e/harness), launches the recorded
// application (IF-6, recording notice acknowledged), opens the IF-7 channel
// (api/spec/remote-channel.md) with the portal origin, sends the initial
// size, acknowledges the in-band recording notice, waits until the session
// is connected and the target has drawn, acknowledges every frame (sync),
// keeps the channel alive, and ends the session with disconnect, so the data
// plane closes the recording as complete.
//
//	go run ./deploy/ci/recordsession -portal https://portal.example.test \
//	  -ca ca.crt -idp <identity provider ID> -app <application ID> \
//	  -user drill -password-file pw -totp-file totp
//
// The password is read from a file and never printed. The TOTP secret that
// the first login enrolls is kept in -totp-file (mode 0600), so a retry
// logs in with it; the 30-second period of the last login is kept next to
// it (<totp-file>.period), and a retry waits for a later period, so no
// code is submitted twice.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	portalapi "github.com/zerorayhq/zeroray/api/gen/go/openapi/portal"
	"github.com/zerorayhq/zeroray/test/e2e/harness"
)

const subprotocol = "zeroray-remote.v1"

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "recordsession:", err)
		os.Exit(1)
	}
}

func run(args []string, logw io.Writer) error {
	fs := flag.NewFlagSet("recordsession", flag.ContinueOnError)
	portal := fs.String("portal", "", "portal origin, https://portal.<domain> (required)")
	caFile := fs.String("ca", "", "PEM bundle that the portal and identity provider certificates verify against")
	idp := fs.String("idp", "", "identity provider ID (empty: the portal's only provider)")
	appID := fs.String("app", "", "ID of the recorded remote application (required)")
	user := fs.String("user", "", "user name at the identity provider (required)")
	pwFile := fs.String("password-file", "", "file holding the user's password (required)")
	totpFile := fs.String("totp-file", "", "file that keeps the enrolled TOTP secret across runs (required)")
	hold := fs.Duration("hold", 5*time.Second, "how long the connected session stays open before disconnect")
	timeout := fs.Duration("timeout", 3*time.Minute, "limit for the whole run")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *portal == "" || *appID == "" || *user == "" || *pwFile == "" || *totpFile == "" {
		return errors.New("-portal, -app, -user, -password-file and -totp-file are required")
	}
	app, err := uuid.Parse(*appID)
	if err != nil {
		return fmt.Errorf("-app: %w", err)
	}
	pw, err := os.ReadFile(*pwFile) //nolint:gosec // operator-supplied path
	if err != nil {
		return err
	}
	base := strings.TrimRight(*portal, "/")
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	rt, err := harness.Transport(*caFile, nil)
	if err != nil {
		return err
	}
	b := harness.NewBrowser(rt)
	// The first login enrolls; a retry finds the secret in the file.
	totp, err := harness.OpenTOTPStore(*totpFile)
	if err != nil {
		return err
	}
	periodFile := *totpFile + ".period"
	if d := untilFreshPeriod(readPeriod(periodFile), time.Now()); d > 0 {
		_, _ = fmt.Fprintf(logw, "recordsession: waiting %s for a TOTP period not used before\n", d.Round(time.Second))
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	u := harness.User{Username: *user, Password: strings.TrimRight(string(pw), "\r\n")}
	err = harness.Login(ctx, b, harness.LoginOptions{PortalURL: base, IdPID: *idp, User: u, TOTP: totp})
	// Every code of this login lies in a period up to now's, whatever the
	// outcome: the next run starts in a later one.
	if werr := os.WriteFile(periodFile, []byte(strconv.FormatInt(totpPeriod(time.Now()), 10)), 0o600); werr != nil && err == nil {
		err = werr
	}
	if err != nil {
		return fmt.Errorf("login as %s: %w", u.Username, err)
	}
	_, _ = fmt.Fprintf(logw, "recordsession: logged in as %s\n", u.Username)

	wsURL, err := launch(ctx, b, base, app)
	if err != nil {
		return err
	}
	return session(ctx, b, base, wsURL, *hold, logw)
}

// totpPeriod is the 30-second TOTP period (RFC 6238 time step) of t.
func totpPeriod(t time.Time) int64 { return t.Unix() / 30 }

// readPeriod returns the period stored in path, or -1 when there is none.
func readPeriod(path string) int64 {
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return -1
	}
	p, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return -1
	}
	return p
}

// untilFreshPeriod is how long to wait at now until a period after last
// begins (with a margin for clock rounding); zero when now is already in
// a later period.
func untilFreshPeriod(last int64, now time.Time) time.Duration {
	if last < 0 || totpPeriod(now) > last {
		return 0
	}
	next := time.Unix((last+1)*30, 0)
	return next.Sub(now) + 200*time.Millisecond
}

// launch authorizes the application for the session (IF-6) with the
// recording notice acknowledged and returns the IF-7 WebSocket address.
func launch(ctx context.Context, b *harness.Browser, base string, app uuid.UUID) (string, error) {
	var csrf string
	api, err := portalapi.NewClientWithResponses(base+"/api/portal/v1",
		portalapi.WithHTTPClient(b.Client),
		portalapi.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
			if r.Method != http.MethodGet && csrf != "" {
				r.Header.Set("X-Zeroray-CSRF", csrf)
			}
			return nil
		}))
	if err != nil {
		return "", err
	}
	me, err := api.GetMeWithResponse(ctx)
	if err != nil {
		return "", err
	}
	if me.JSON200 == nil {
		return "", fmt.Errorf("GET /me: status %d", me.StatusCode())
	}
	csrf = me.JSON200.CsrfToken
	ack := true
	res, err := api.LaunchApplicationWithResponse(ctx, app, portalapi.LaunchRequest{RecordingNoticeAcknowledged: &ack})
	if err != nil {
		return "", err
	}
	if res.JSON200 == nil || res.JSON200.Remote == nil {
		return "", fmt.Errorf("launch of application %s: status %d (want a remote launch result)", app, res.StatusCode())
	}
	r := res.JSON200.Remote
	if !r.Recording {
		return "", fmt.Errorf("application %s is not recorded (recording mode %q)", app, r.RecordingMode)
	}
	return r.WebsocketUrl, nil
}

// session runs the IF-7 channel until the target has drawn, holds it, and
// ends it with disconnect.
func session(ctx context.Context, b *harness.Browser, origin, wsURL string, hold time.Duration, logw io.Writer) error {
	c, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:   b.Client,
		HTTPHeader:   http.Header{"Origin": {origin}},
		Subprotocols: []string{subprotocol},
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return fmt.Errorf("open the remote channel: %w", err)
	}
	defer func() { _ = c.CloseNow() }()
	c.SetReadLimit(4 << 20)
	if c.Subprotocol() != subprotocol {
		return fmt.Errorf("server selected subprotocol %q", c.Subprotocol())
	}
	send := func(elems ...string) error {
		return c.Write(ctx, websocket.MessageText, []byte(Encode(elems...)))
	}

	type msg struct {
		data []byte
		err  error
	}
	in := make(chan msg)
	go func() {
		for {
			_, data, err := c.Read(ctx)
			select {
			case in <- msg{data, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	// Keepalive pings start once the size is sent (IF-7 section 2.1).
	keepalive := time.NewTicker(4 * time.Second)
	defer keepalive.Stop()
	var pg pings
	var (
		opened, sized, connected, active, disconnected bool
		frames                                         int
		connectedAt                                    time.Time
	)
	// Once the session is connected, recorded and drawn, and has been open
	// for hold, the user ends it (close 1000, recording complete).
	maybeDisconnect := func() error {
		if !connected || !active || frames == 0 || disconnected || time.Since(connectedAt) < hold {
			return nil
		}
		disconnected = true
		return send("disconnect")
	}
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("session did not finish in time (connected %t, recording active %t, frames %d)", connected, active, frames)
		case <-keepalive.C:
			if !sized {
				continue
			}
			if err := send(pg.ping(time.Now())...); err != nil {
				return err
			}
			if err := maybeDisconnect(); err != nil {
				return err
			}
		case m := <-in:
			if m.err != nil {
				if !disconnected {
					return fmt.Errorf("channel closed before disconnect (connected %t, recording active %t, frames %d): %w", connected, active, frames, m.err)
				}
				if s := websocket.CloseStatus(m.err); s != websocket.StatusNormalClosure {
					return fmt.Errorf("channel closed with %v after disconnect, want 1000: %w", s, m.err)
				}
				if !active || frames == 0 {
					return fmt.Errorf("session ended without an active recording (%t) or a drawn frame (%d)", active, frames)
				}
				_, _ = fmt.Fprintf(logw, "recordsession: session recorded and ended normally (%d frames)\n", frames)
				return nil
			}
			ins, err := Parse(string(m.data))
			if err != nil {
				return fmt.Errorf("server message: %w", err)
			}
			for _, inst := range ins {
				switch op := inst[0]; {
				case op == "" && len(inst) == 2 && !opened:
					// 0.,36.<channel-id>; opens the channel; the size follows.
					opened = true
					sized = true
					if err := send("size", "1024", "768", "96"); err != nil {
						return err
					}
				case op == "" && len(inst) == 3 && inst[1] == "ping":
					// The answer to an own ping ends there; a ping of the
					// data plane is echoed once.
					if echo := pg.answer(inst[2]); echo != nil {
						if err := send(echo...); err != nil {
							return err
						}
					}
				case op == "zeroray-recording" && len(inst) == 3:
					switch inst[2] {
					case "notice":
						if err := send("zeroray-recording-ack", inst[1]); err != nil {
							return err
						}
					case "active":
						active = true
					case "interrupted":
						return errors.New("recording interrupted during the session")
					}
				case op == "zeroray-status" && len(inst) == 2:
					if inst[1] == "connected" && !connected {
						connected, connectedAt = true, time.Now()
						_, _ = fmt.Fprintln(logw, "recordsession: session connected")
					}
				case op == "sync" && len(inst) >= 2:
					frames++
					if err := send("sync", inst[1]); err != nil {
						return err
					}
				case op == "error":
					return fmt.Errorf("server error instruction: %q", strings.Join(inst[1:], " "))
				}
			}
			if !opened {
				return errors.New("first message is not the channel ID")
			}
			if err := maybeDisconnect(); err != nil {
				return err
			}
		}
	}
}

// pings tracks the keepalive pings of the channel (IF-7 section 2.1): the
// data plane answers an own ping with the identical instruction, which must
// not be echoed back, and a ping of the data plane is echoed exactly once,
// as the remote client does (web/remote-client/src/tunnel.ts).
type pings struct {
	sent, echoed []string
}

// rememberMax bounds both lists; older timestamps are forgotten.
const rememberMax = 32

func remember(list []string, ts string) []string {
	list = append(list, ts)
	if len(list) > rememberMax {
		list = list[len(list)-rememberMax:]
	}
	return list
}

// ping returns a new keepalive instruction and records its timestamp. Two
// pings in the same millisecond get distinct timestamps.
func (p *pings) ping(now time.Time) []string {
	ms := now.UnixMilli()
	ts := strconv.FormatInt(ms, 10)
	for slices.Contains(p.sent, ts) {
		ms++
		ts = strconv.FormatInt(ms, 10)
	}
	p.sent = remember(p.sent, ts)
	return []string{"", "ping", ts}
}

// answer handles a ping instruction from the data plane with timestamp ts
// and returns the instruction to send back, or nil: nil for the answer to
// an own ping and for a ping already echoed.
func (p *pings) answer(ts string) []string {
	if i := slices.Index(p.sent, ts); i >= 0 {
		p.sent = slices.Delete(p.sent, i, i+1)
		return nil
	}
	if slices.Contains(p.echoed, ts) {
		return nil
	}
	p.echoed = remember(p.echoed, ts)
	return []string{"", "ping", ts}
}

// Encode writes one Guacamole instruction: each element as
// <length>.<value>, where the length counts Unicode code points, separated
// by commas and terminated by a semicolon (IF-7 section 2).
func Encode(elems ...string) string {
	var sb strings.Builder
	for i, e := range elems {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.Itoa(utf8.RuneCountInString(e)))
		sb.WriteByte('.')
		sb.WriteString(e)
	}
	sb.WriteByte(';')
	return sb.String()
}

// Parse splits one WebSocket text message into its complete Guacamole
// instructions; an instruction never spans two messages (IF-7 section 2).
func Parse(s string) ([][]string, error) {
	var out [][]string
	var cur []string
	for len(s) > 0 {
		dot := strings.IndexByte(s, '.')
		if dot <= 0 {
			return nil, errors.New("element without a length")
		}
		n, err := strconv.Atoi(s[:dot])
		if err != nil || n < 0 {
			return nil, fmt.Errorf("bad element length %q", s[:dot])
		}
		s = s[dot+1:]
		// The length counts code points: walk n runes.
		end := 0
		for i := 0; i < n; i++ {
			if end >= len(s) {
				return nil, errors.New("element shorter than its length")
			}
			_, size := utf8.DecodeRuneInString(s[end:])
			end += size
		}
		cur = append(cur, s[:end])
		s = s[end:]
		if s == "" {
			return nil, errors.New("instruction without terminator")
		}
		switch s[0] {
		case ',':
		case ';':
			out = append(out, cur)
			cur = nil
		default:
			return nil, fmt.Errorf("unexpected %q after an element", s[0])
		}
		s = s[1:]
	}
	if cur != nil {
		return nil, errors.New("instruction without terminator")
	}
	return out, nil
}
