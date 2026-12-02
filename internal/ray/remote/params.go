package remote

import (
	"errors"
	"path"
	"sort"
	"strconv"
	"strings"

	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
)

// protocolOptions is the per-protocol allow-list of guacd parameters that
// the application settings may set through
// RemoteConnectionParameters.protocol_options (IF-3). Everything that
// chooses the target, carries credentials, enables a transfer channel,
// writes files on the ray or changes guacd's own recording is
// deliberately absent: those come only from the signed fields and the
// ray configuration (section 5.6, section 8.4, ADR-0029 decision 5).
var protocolOptions = map[string]map[string]bool{
	"rdp": set(
		"security", "ignore-cert", "color-depth", "resize-method", "console", "server-layout", "timezone",
		"enable-wallpaper", "enable-theming", "enable-font-smoothing", "enable-full-window-drag",
		"enable-desktop-composition", "enable-menu-animations", "disable-bitmap-caching",
		"disable-offscreen-caching", "disable-glyph-caching", "disable-audio", "normalize-clipboard",
		"read-only", "force-lossless",
	),
	"vnc": set(
		"color-depth", "swap-red-blue", "cursor", "encodings", "read-only", "autoretry",
		"disable-display-resize", "force-lossless", "compress-level", "quality-level",
	),
	"ssh": set(
		"font-name", "font-size", "color-scheme", "terminal-type", "scrollback", "server-alive-interval",
		"locale", "timezone", "backspace", "read-only",
	),
	"telnet": set(
		"font-name", "font-size", "color-scheme", "terminal-type", "scrollback", "backspace", "read-only",
		"username-regex", "password-regex", "login-success-regex", "login-failure-regex",
	),
}

// sensitiveParameters are removed from a session once it ends; they are
// never logged.
var sensitiveParameters = []string{"username", "password", "domain", "private-key", "passphrase"}

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return ""
}

// buildParameters returns the guacd connection parameters for a session
// and the names of protocol options that were ignored. clipboard and files
// are the effective flags (both the grant and the signed parameters allow
// them).
func buildParameters(t Target, rp *tunnelv1.RemoteConnectionParameters, creds *tunnelv1.RemoteCredentials, clipboard, files bool, driveRoot string) (map[string]string, []string) {
	pname := protocolName(t.Protocol)
	v := map[string]string{}
	var dropped []string
	allowed := protocolOptions[pname]
	for name, val := range rp.GetProtocolOptions() {
		if allowed[name] {
			v[name] = val
		} else {
			dropped = append(dropped, name)
		}
	}
	sort.Strings(dropped)

	// Target from the ray's signed configuration only (FR-CON-04).
	v["hostname"] = t.Host
	v["port"] = strconv.FormatUint(uint64(t.Port), 10)

	// Clipboard in both directions (FR-ACC-05); enforced by guacd as the
	// second line behind the data plane filter (section 8.4).
	v["disable-copy"] = boolString(!clipboard)
	v["disable-paste"] = boolString(!clipboard)

	switch pname {
	case "rdp":
		v["enable-drive"] = boolString(files)
		v["disable-download"] = boolString(!files)
		v["disable-upload"] = boolString(!files)
		if files {
			// One drive per grant on the ray's scratch volume.
			v["drive-name"] = "ZeroRay"
			v["drive-path"] = path.Join(driveRoot, rp.GetGrantJti())
			v["create-drive-path"] = "true"
		}
		v["enable-printing"] = ""
		v["enable-audio-input"] = ""
	case "ssh":
		v["enable-sftp"] = boolString(files)
		v["sftp-disable-download"] = boolString(!files)
		v["sftp-disable-upload"] = boolString(!files)
		// Pinned host key; a different key is refused by guacd (section
		// 5.6).
		// Prepare has checked the key and the host; a line that cannot be
		// built leaves host-key empty and Run refuses the session.
		if k := rp.GetSshHostKey(); k != "" {
			if line, err := knownHostsLine(t.Host, k); err == nil {
				v["host-key"] = line
			}
		}
	case "vnc":
		// SFTP for VNC would need a second target; not offered in V1.
		v["enable-sftp"] = ""
	}

	if creds != nil {
		v["username"] = creds.GetUsername()
		v["password"] = creds.GetPassword()
		switch pname {
		case "rdp":
			v["domain"] = creds.GetDomain()
		case "ssh":
			v["private-key"] = creds.GetSshPrivateKeyPem()
			v["passphrase"] = creds.GetSshPrivateKeyPassphrase()
		}
	}
	return v, dropped
}

// knownHostsLine turns a host key in the contract form `<algorithm>
// <base64>` (IF-3 ssh_host_key) into the known_hosts line guacd expects
// for its host-key parameter: guacd reads the value with
// libssh2_knownhost_readline and checks it against the `hostname`
// parameter, so the line must start with that host. libssh2 matches a
// plain host entry for any port. ADR-0050.
func knownHostsLine(host, key string) (string, error) {
	if host == "" || strings.HasPrefix(host, "|") || strings.ContainsFunc(host, func(r rune) bool {
		return r <= ' ' || r == 0x7f || strings.ContainsRune(",#*?!", r)
	}) {
		return "", errors.New("remote: target host not usable in a known_hosts line")
	}
	if key == "" || strings.ContainsFunc(key, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", errors.New("remote: host key not usable in a known_hosts line")
	}
	return host + " " + key, nil
}
