package server

// The fake IF-7 remote session channel (api/spec/remote-channel.md) for the
// Playwright flows of the remote session shell. It plays the data plane and
// a target: channel ID, handshake size, status, recording notice and
// acknowledgement, a drawn screen, then it echoes keepalives and records
// what the browser sends. Tests drive it with POST /__e2e/remote/<action>
// and read what it saw with GET /__e2e/remote.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	subprotocol = "zeroray-remote.v1"
	// pixel is a 1 x 1 PNG.
	pixel = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)

// channelLog is what the fake saw on the latest channel of an e2e session.
type channelLog struct {
	Application  string            `json:"application"`
	Size         []string          `json:"size"`
	RecordingAck string            `json:"recording_ack"`
	Credentials  map[string]string `json:"credentials"`
	Clipboard    string            `json:"clipboard"`
	Uploads      map[string]string `json:"uploads"`
	Keys         int               `json:"keys"`
	ClosedBy     string            `json:"closed_by"`
	CloseCode    int               `json:"close_code"`
	Open         bool              `json:"open"`
}

type channel struct {
	mu      sync.Mutex
	log     channelLog
	mode    string
	control chan string
}

type channels struct {
	mu sync.Mutex
	m  map[string]*channel
}

func (cs *channels) get(session string) *channel {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.m[session]
}

func (cs *channels) set(session string, ch *channel) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.m[session] = ch
}

// encode builds one Guacamole instruction, lengths in code points (IF-7 section 2).
func encode(opcode string, args ...string) string {
	var b strings.Builder
	el := func(s string) { fmt.Fprintf(&b, "%d.%s", utf8.RuneCountInString(s), s) }
	el(opcode)
	for _, a := range args {
		b.WriteByte(',')
		el(a)
	}
	b.WriteByte(';')
	return b.String()
}

// parse splits a message into instructions.
func parse(msg string) ([][]string, error) {
	var out [][]string
	rs := []rune(msg)
	var cur []string
	for i := 0; i < len(rs); {
		j := i
		for j < len(rs) && rs[j] >= '0' && rs[j] <= '9' {
			j++
		}
		if j == i || j >= len(rs) || rs[j] != '.' {
			return nil, errors.New("malformed length")
		}
		n, _ := strconv.Atoi(string(rs[i:j]))
		start := j + 1
		if start+n >= len(rs) {
			return nil, errors.New("truncated")
		}
		cur = append(cur, string(rs[start:start+n]))
		term := rs[start+n]
		i = start + n + 1
		switch term {
		case ',':
		case ';':
			out = append(out, cur)
			cur = nil
		default:
			return nil, errors.New("malformed terminator")
		}
	}
	if cur != nil {
		return nil, errors.New("incomplete")
	}
	return out, nil
}

// remoteLaunch is the IF-6 remote launch result for an application of the fake.
func remoteLaunch(base, app, protocol, mode string, notice any, granted bool) map[string]any {
	recorded := mode != "off"
	return map[string]any{
		"websocket_url": "ws" + strings.TrimPrefix(base, "http") + "/remote/v1/connect?application=" + app,
		"subprotocol":   subprotocol,
		"protocol":      protocol, "clipboard": granted, "file_transfer": granted, "credentials_prompt": granted,
		"recording": recorded, "recording_mode": mode, "recording_notice": notice,
	}
}

func (st *state) serveRemote(w http.ResponseWriter, r *http.Request) {
	// Cross-site WebSocket hijacking defense of IF-7 section 1.
	if r.Header.Get("Origin") != st.base {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	c, err := wsUpgrade(w, r, subprotocol)
	if err != nil {
		return
	}
	app := r.URL.Query().Get("application")
	ch := &channel{control: make(chan string, 8), log: channelLog{Application: app, Credentials: map[string]string{}, Uploads: map[string]string{}, Open: true}}
	cookie, cerr := r.Cookie(sessionCookie)
	if cerr != nil || !st.loggedIn(cookie.Value) {
		c.Close(4401, "not authenticated")
		return
	}
	st.channels.set(cookie.Value, ch)
	defer func() {
		ch.mu.Lock()
		ch.log.Open = false
		ch.mu.Unlock()
	}()

	send := func(ins ...string) { _ = c.WriteText(strings.Join(ins, "")) }
	closeWith := func(code int, by string) {
		ch.mu.Lock()
		ch.log.CloseCode, ch.log.ClosedBy = code, by
		ch.mu.Unlock()
		c.Close(code, "")
	}

	send(encode("", "8f1d2c3b-4a5e-4f60-9a7b-0c1d2e3f4a5b"))
	msg, _, err := c.ReadText()
	if err != nil {
		return
	}
	first, err := parse(msg)
	if err != nil || len(first) == 0 || first[0][0] != "size" || len(first[0]) != 4 {
		closeWith(4400, "server")
		return
	}
	ch.mu.Lock()
	ch.log.Size = first[0][1:]
	ch.mu.Unlock()
	send(encode("zeroray-status", "authorizing"))

	// The recording mode the data plane enforces on this channel. Scenario
	// recording-on runs the bastion in mode on (IF-7 section 4: only mode on
	// has "interrupted"); scenario recording-added turns recording on for
	// the desktop after its launch said "off", so the shell must ask.
	scenario := ""
	if s := st.get(cookie.Value); s != nil {
		scenario = s.scenario
	}
	ch.mode = channelMode(app, scenario)
	recorded := ch.mode != "off"
	if recorded {
		send(encode("zeroray-recording", ch.mode, "notice"))
		acked := false
		deadline := time.Now().Add(10 * time.Second)
		for !acked && time.Now().Before(deadline) {
			msg, code, err := c.ReadText()
			if err != nil {
				ch.mu.Lock()
				ch.log.CloseCode, ch.log.ClosedBy = code, "browser"
				ch.mu.Unlock()
				return
			}
			ins, _ := parse(msg)
			for _, in := range ins {
				if in[0] == "zeroray-recording-ack" && len(in) == 2 && in[1] == ch.mode {
					acked = true
					ch.mu.Lock()
					ch.log.RecordingAck = in[1]
					ch.mu.Unlock()
				}
			}
		}
		if !acked {
			closeWith(4408, "server")
			return
		}
	}
	send(encode("zeroray-status", "connecting"))
	// A 640 x 480 screen filled with one color, plus one image as a data
	// URI (png) and one as an image stream (img), which the strict CSP must
	// allow (img-src data: blob:), then a frame boundary.
	send(encode("size", "0", "640", "480"),
		encode("rect", "0", "0", "0", "640", "480"),
		encode("cfill", "14", "0", "29", "78", "120", "255"),
		encode("png", "14", "0", "10", "10", pixel),
		encode("img", "3", "14", "0", "image/png", "20", "10"), encode("blob", "3", pixel), encode("end", "3"),
		encode("sync", strconv.FormatInt(time.Now().UnixMilli(), 10)))
	if recorded {
		send(encode("zeroray-recording", ch.mode, "active"))
	}
	send(encode("zeroray-status", "connected"))

	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case action := <-ch.control:
				ch.act(action, send, closeWith)
			}
		}
	}()
	defer close(done)

	argv := map[string]string{}  // browser stream -> credential name
	files := map[string]string{} // browser stream -> uploaded file name
	clip := map[string]bool{}
	for {
		msg, code, err := c.ReadText()
		if err != nil {
			ch.mu.Lock()
			if ch.log.ClosedBy == "" {
				ch.log.CloseCode, ch.log.ClosedBy = code, "browser"
			}
			ch.mu.Unlock()
			return
		}
		ins, err := parse(msg)
		if err != nil {
			closeWith(4400, "server")
			return
		}
		for _, in := range ins {
			ch.mu.Lock()
			switch {
			case in[0] == "" && len(in) == 3 && in[1] == "ping":
				send(encode("", "ping", in[2]))
			case in[0] == "key":
				ch.log.Keys++
			case in[0] == "argv" && len(in) == 4:
				argv[in[1]] = in[3]
			case in[0] == "clipboard" && len(in) == 3:
				clip[in[1]] = true
				ch.log.Clipboard = ""
			case in[0] == "file" && len(in) == 4:
				files[in[1]] = in[3]
				ch.log.Uploads[in[3]] = ""
				send(encode("ack", in[1], "OK", "0"))
			case in[0] == "blob" && len(in) == 3:
				data, _ := base64.StdEncoding.DecodeString(in[2])
				switch {
				case argv[in[1]] != "":
					ch.log.Credentials[argv[in[1]]] += string(data)
				case clip[in[1]]:
					ch.log.Clipboard += string(data)
				case files[in[1]] != "":
					ch.log.Uploads[files[in[1]]] += string(data)
					send(encode("ack", in[1], "OK", "0"))
				}
			case in[0] == "end" && len(in) == 2:
				delete(argv, in[1])
				delete(clip, in[1])
				delete(files, in[1])
			case in[0] == "disconnect":
				ch.mu.Unlock()
				closeWith(1000, "browser")
				return
			}
			ch.mu.Unlock()
		}
	}
}

// launchMode is the recording mode the IF-6 launch result reports.
func launchMode(app, scenario string) string {
	switch {
	case app == appBastion && scenario == "recording-on":
		return "on"
	case app == appBastion:
		return "required"
	}
	return "off"
}

// channelMode is the recording mode the IF-7 channel enforces; it differs
// from the launch result only in scenario recording-added.
func channelMode(app, scenario string) string {
	if app == appDesktop && scenario == "recording-added" {
		return "on"
	}
	return launchMode(app, scenario)
}

// act carries out a test's control action on the open channel.
func (ch *channel) act(action string, send func(...string), closeWith func(int, string)) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	switch {
	case action == "recording-fail":
		// IF-7 section 4: mode on continues with "interrupted"; mode
		// required closes with 4412 (FR-REC-01).
		if ch.mode == "required" {
			closeWith(4412, "server")
		} else {
			send(encode("zeroray-recording", ch.mode, "interrupted"))
		}
	case action == "resume":
		send(encode("zeroray-recording", ch.mode, "active"))
	case action == "clipboard":
		send(encode("clipboard", "1", "text/plain"), encode("blob", "1", b64("copied in the session")), encode("end", "1"))
	case action == "file":
		send(encode("file", "2", "text/plain", "report.txt"), encode("blob", "2", b64("report body")), encode("end", "2"))
	case action == "credentials":
		send(encode("required", "username", "password"))
	case strings.HasPrefix(action, "close-"):
		code, err := strconv.Atoi(strings.TrimPrefix(action, "close-"))
		if err == nil {
			closeWith(code, "server")
		}
	}
}

func (st *state) serveRemoteControl(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	var ch *channel
	if err == nil {
		ch = st.channels.get(cookie.Value)
	}
	if ch == nil {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"channel":null}`))
		return
	}
	if r.Method == http.MethodPost {
		select {
		case ch.control <- strings.TrimPrefix(r.URL.Path, "/__e2e/remote/"):
		default:
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"channel": ch.log})
}
