package remote

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/common/v1"
	tunnelv1 "github.com/zerorayhq/zeroray/api/gen/go/zeroray/tunnel/v1"
	"github.com/zerorayhq/zeroray/internal/dataplane/remote/guac"
)

// TestRealGuacdFirstSync_FR_ACC_03_FR_ACC_06 runs Prepare and Run against a
// real guacd and a sample target of deploy/targets, with stored credentials
// injected by the ray, and waits for guacd's first sync (the check of the
// browser flow B, issue #107), with the early resize and pointer input of
// the browser that made guacd's VNC plugin crash (issue #154). It is
// opt-in, see README.md "Testing against a real guacd":
//
//	ZERORAY_TEST_GUACD_ADDR       guacd, for example 127.0.0.1:4822
//	ZERORAY_TEST_TARGET           protocol=host:port as guacd resolves it
//	ZERORAY_TEST_TARGET_PASSWORD  the target's TARGET_PASSWORD (user demo)
//	ZERORAY_TEST_HOST_KEY         SSH only: the pinned `<algorithm> <base64>`
func TestRealGuacdFirstSync_FR_ACC_03_FR_ACC_06(t *testing.T) {
	addr, target, pw := os.Getenv("ZERORAY_TEST_GUACD_ADDR"), os.Getenv("ZERORAY_TEST_TARGET"), os.Getenv("ZERORAY_TEST_TARGET_PASSWORD")
	if addr == "" || target == "" || pw == "" {
		t.Skip("set ZERORAY_TEST_GUACD_ADDR, ZERORAY_TEST_TARGET and ZERORAY_TEST_TARGET_PASSWORD to run against a real guacd")
	}
	protocols := map[string]commonv1.ApplicationProtocol{
		"rdp": commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_RDP, "vnc": commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_VNC,
		"ssh": commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_SSH, "telnet": commonv1.ApplicationProtocol_APPLICATION_PROTOCOL_TELNET,
	}
	name, hostPort, _ := strings.Cut(target, "=")
	host, portText, err := net.SplitHostPort(hostPort)
	port, perr := strconv.ParseUint(portText, 10, 16)
	if protocols[name] == 0 || err != nil || perr != nil {
		t.Fatalf("ZERORAY_TEST_TARGET %q: want protocol=host:port", target)
	}
	tg := Target{Protocol: protocols[name], Host: host, Port: uint32(port)}
	// Like test/e2e/cmd/e2eprepare: VNC authentication uses 8 characters.
	if name == "vnc" && len(pw) > 8 {
		pw = pw[:8]
	}
	f := newFixture(t)
	f.gw.o.GuacdAddr = addr
	params := f.params(func(rp *tunnelv1.RemoteConnectionParameters) {
		rp.Protocol = tg.Protocol
		rp.ProtocolOptions = nil
		rp.SshHostKey = os.Getenv("ZERORAY_TEST_HOST_KEY")
		if name == "rdp" {
			rp.ProtocolOptions = map[string]string{"security": "any", "ignore-cert": "true"}
		}
		rp.SealedCredentials = f.seal(&tunnelv1.RemoteCredentials{Username: "demo", Password: pw}, tConn)
	})
	s, code, msg := f.gw.Prepare(params, f.binding(), tg)
	if s == nil {
		t.Fatalf("prepare: %v %s", code, msg)
	}
	dp, conn := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = dp.Close() })
	defer stop()
	go s.Run(ctx, conn)
	// Like the browser, send a resize and pointer motion right behind the
	// initial size, before guacd has connected to the target. guacd 1.6
	// dies on these in its VNC plugin unless the ray holds them back until
	// the first frame (issue #154, ADR-0074).
	go func() {
		_ = guac.NewWriter(dp).Write(guac.New("size", "1280", "720", "96"), guac.New("size", "1024", "700"), guac.New("mouse", "10", "10", "0"))
	}()
	r := guac.NewReader(dp, 0)
	for {
		in, err := r.Read()
		if err != nil {
			t.Fatalf("no sync before the stream ended: %v\nray log:\n%s", err, f.logs)
		}
		switch in.Opcode {
		case "sync":
			return
		case "required":
			// The data plane drops this with stored credentials and guacd
			// then waits forever: the hang of issue #107.
			t.Fatalf("guacd asked for %v although the ray injected stored credentials", in.Args)
		case "error":
			t.Fatalf("guacd reported %v", in.Args)
		}
	}
}
