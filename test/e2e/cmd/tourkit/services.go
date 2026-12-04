package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits that keep a misbehaving client from exhausting the fixture.
const (
	maxHookBody      = 1 << 20
	maxHookRequests  = 1000
	maxSyslogMessage = 64 << 10
	maxSyslogStored  = 50_000
)

// HookConfig is how the stub answers calls to one hook (PUT /hooks/{key}).
type HookConfig struct {
	// Verdict: allow or deny (200 with that verdict), pending (202, the
	// verdict is pushed later) or error (500).
	Verdict string `json:"verdict"`
	// TTL is the ttl of a 200 answer in seconds; 0 omits it.
	TTL    int    `json:"ttl,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// HookCall is one call the stub received.
type HookCall struct {
	ReceivedAt time.Time         `json:"received_at"`
	Headers    map[string]string `json:"headers"`
	Body       json.RawMessage   `json:"body"`
	// RawBody is the body exactly as received, for signature checks.
	RawBody string `json:"raw_body"`
	// Answered is the HTTP status the stub answered with.
	Answered int `json:"answered"`
}

// SyslogMessage is one message the sink received, without framing.
type SyslogMessage struct {
	ReceivedAt time.Time `json:"received_at"`
	Message    string    `json:"message"`
}

// Info tells the test how the control plane reaches the services.
type Info struct {
	WebhookBaseURL string     `json:"webhook_base_url"`
	Syslog         SyslogInfo `json:"syslog"`
}

// SyslogInfo is the address of the syslog sink as the control plane sees it.
type SyslogInfo struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Transport  string `json:"transport"`
	ServerName string `json:"server_name"`
}

type state struct {
	mu       sync.Mutex
	hooks    map[string]HookConfig
	calls    map[string][]HookCall
	messages []SyslogMessage
}

func newState() *state {
	return &state{hooks: map[string]HookConfig{}, calls: map[string][]HookCall{}}
}

func runServices(args []string) error {
	fs := flag.NewFlagSet("services", flag.ExitOnError)
	webhookAddr := fs.String("webhook", ":443", "HTTPS listen address of the webhook stub")
	syslogAddr := fs.String("syslog", ":6514", "TLS listen address of the syslog sink")
	controlAddr := fs.String("control", ":8080", "plain HTTP listen address of the control API")
	names := fs.String("names", "localhost", "comma-separated DNS names of the certificate; the first is advertised")
	_ = fs.Parse(args)

	ca, err := newAuthority("ZeroRay tour kit services CA")
	if err != nil {
		return err
	}
	list := splitNames(*names)
	cert, err := ca.leaf(list)
	if err != nil {
		return err
	}
	st := newState()
	info := Info{WebhookBaseURL: "https://" + hostPort(list[0], *webhookAddr, 443) + "/hook/"}
	info.Syslog = SyslogInfo{Host: list[0], Port: portOf(*syslogAddr, 6514), Transport: "tcp_tls", ServerName: list[0]}

	errc := make(chan error, 3)
	hook := server(*webhookAddr, st.hookHandler())
	hook.TLSConfig = tlsConfig(cert)
	go func() { errc <- hook.ListenAndServeTLS("", "") }()
	ln, err := tls.Listen("tcp", *syslogAddr, tlsConfig(cert))
	if err != nil {
		return err
	}
	go func() { errc <- st.serveSyslog(ln) }()
	control := server(*controlAddr, st.controlHandler(info, ca.pem))
	go func() { errc <- control.ListenAndServe() }()
	log.Printf("services: webhook stub on %s, syslog sink on %s, control API on %s, certificate for %s", *webhookAddr, *syslogAddr, *controlAddr, strings.Join(list, ", "))
	return <-errc
}

func portOf(addr string, def int) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return def
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return def
	}
	return n
}

func hostPort(host, addr string, def int) string {
	if p := portOf(addr, def); p != def {
		return net.JoinHostPort(host, strconv.Itoa(p))
	}
	return host
}

// hookHandler serves POST /hook/{key}, the outbound call of IF-9.
func (s *state) hookHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /hook/{key}", func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		body, err := io.ReadAll(io.LimitReader(r.Body, maxHookBody))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		parsed := json.RawMessage(body)
		if !json.Valid(body) {
			parsed, _ = json.Marshal(string(body))
		}
		headers := map[string]string{}
		for k, v := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "zeroray-") || strings.EqualFold(k, "Content-Type") {
				headers[http.CanonicalHeaderKey(k)] = strings.Join(v, " ")
			}
		}
		s.mu.Lock()
		cfg, ok := s.hooks[key]
		status := http.StatusNotFound
		if ok {
			switch cfg.Verdict {
			case "allow", "deny":
				status = http.StatusOK
			case "pending":
				status = http.StatusAccepted
			default:
				status = http.StatusInternalServerError
			}
		}
		calls := append(s.calls[key], HookCall{ReceivedAt: time.Now().UTC(), Headers: headers, Body: parsed, RawBody: string(body), Answered: status})
		if len(calls) > maxHookRequests {
			calls = calls[len(calls)-maxHookRequests:]
		}
		s.calls[key] = calls
		s.mu.Unlock()
		switch status {
		case http.StatusOK:
			resp := map[string]any{"verdict": cfg.Verdict}
			if cfg.TTL > 0 {
				resp["ttl"] = cfg.TTL
			}
			if cfg.Reason != "" {
				resp["reason"] = cfg.Reason
			}
			writeJSON(w, status, resp)
		case http.StatusAccepted:
			w.WriteHeader(status)
		default:
			http.Error(w, http.StatusText(status), status)
		}
	})
	return mux
}

// controlHandler is the test's view: hook configuration, recorded calls and
// received syslog messages.
func (s *state) controlHandler(info Info, caPEM []byte) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /info", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, info) })
	mux.HandleFunc("GET /ca.pem", pemHandler(caPEM))
	mux.HandleFunc("PUT /hooks/{key}", func(w http.ResponseWriter, r *http.Request) {
		var cfg HookConfig
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			http.Error(w, "invalid body: "+err.Error(), http.StatusBadRequest)
			return
		}
		switch cfg.Verdict {
		case "allow", "deny", "pending", "error":
		default:
			http.Error(w, "verdict must be allow, deny, pending or error", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.hooks[r.PathValue("key")] = cfg
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, cfg)
	})
	mux.HandleFunc("DELETE /hooks/{key}", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		delete(s.hooks, r.PathValue("key"))
		delete(s.calls, r.PathValue("key"))
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /hooks/{key}/calls", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		calls := append([]HookCall{}, s.calls[r.PathValue("key")]...)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"items": calls})
	})
	// GET /syslog/messages?contains=a&contains=b: messages that contain
	// every given string, oldest first.
	mux.HandleFunc("GET /syslog/messages", func(w http.ResponseWriter, r *http.Request) {
		want := r.URL.Query()["contains"]
		s.mu.Lock()
		out := []SyslogMessage{}
		for _, m := range s.messages {
			if containsAll(m.Message, want) {
				out = append(out, m)
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"items": out})
	})
	return mux
}

func containsAll(s string, want []string) bool {
	for _, w := range want {
		if !strings.Contains(s, w) {
			return false
		}
	}
	return true
}

func (s *state) serveSyslog(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer func() { _ = c.Close() }()
			r := bufio.NewReaderSize(c, 64<<10)
			for {
				msg, err := readFrame(r)
				if err != nil {
					if !errors.Is(err, io.EOF) {
						log.Printf("syslog: %s: %v", c.RemoteAddr(), err)
					}
					return
				}
				if msg == "" {
					continue
				}
				s.mu.Lock()
				s.messages = append(s.messages, SyslogMessage{ReceivedAt: time.Now().UTC(), Message: msg})
				if len(s.messages) > maxSyslogStored {
					s.messages = s.messages[len(s.messages)-maxSyslogStored:]
				}
				s.mu.Unlock()
			}
		}()
	}
}

// readFrame reads one syslog message: RFC 5425 octet counting ("<length>
// <message>") when the frame starts with a digit, else one LF-terminated
// line (non-transparent framing, RFC 6587).
func readFrame(r *bufio.Reader) (string, error) {
	b, err := r.Peek(1)
	if err != nil {
		return "", err
	}
	if b[0] >= '1' && b[0] <= '9' {
		n := 0
		for {
			c, err := r.ReadByte()
			if err != nil {
				return "", err
			}
			if c == ' ' {
				break
			}
			if c < '0' || c > '9' || n > maxSyslogMessage {
				return "", fmt.Errorf("bad octet count")
			}
			n = n*10 + int(c-'0')
		}
		if n > maxSyslogMessage {
			return "", fmt.Errorf("message of %d octets is too long", n)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return strings.TrimRight(string(buf), "\r\n"), nil
	}
	line, err := r.ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		return "", err
	}
	if len(line) > maxSyslogMessage {
		line = line[:maxSyslogMessage]
	}
	return strings.TrimRight(line, "\r\n"), nil
}
