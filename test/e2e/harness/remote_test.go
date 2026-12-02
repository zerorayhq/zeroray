package harness

import (
	"reflect"
	"testing"
)

func TestParseRemoteTargets_FR_ACC_03(t *testing.T) {
	got, err := ParseRemoteTargets("ssh=target-ssh:22, telnet=target-telnet:23,vnc=target-vnc:5900,rdp=target-rdp:3389")
	if err != nil {
		t.Fatal(err)
	}
	want := []RemoteTarget{{"ssh", "target-ssh", 22}, {"telnet", "target-telnet", 23}, {"vnc", "target-vnc", 5900}, {"rdp", "target-rdp", 3389}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"ssh", "ftp=h:21", "ssh=h", "ssh=h:0", "ssh=h:x"} {
		if _, err := ParseRemoteTargets(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	if got, err := ParseRemoteTargets(""); err != nil || got != nil {
		t.Errorf("empty: %v, %v", got, err)
	}
}
