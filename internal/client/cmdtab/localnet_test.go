package cmdtab

import (
	"bytes"
	"strings"
	"testing"
)

func TestLocalNetworkHint(t *testing.T) {
	const refused = `Get "https://192.168.1.20:8443/v1/policy": dial tcp 192.168.1.20:8443: connect: no route to host`
	tests := []struct {
		name, goos, err string
		terminal, want  bool
	}{
		{"mac, ssh session, private address", "darwin", refused, false, true},
		{"mac, in Terminal", "darwin", refused, true, false},
		{"linux", "linux", refused, false, false},
		{"a public address", "darwin", `dial tcp 203.0.113.5:443: connect: no route to host`, false, false},
		{"another error", "darwin", `dial tcp 192.168.1.20:8443: connect: connection refused`, false, false},
		{"ipv6 unique local", "darwin", `dial tcp [fd00::5]:8443: connect: no route to host`, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := LocalNetworkHint(tc.goos, tc.err, tc.terminal)
			if (got != "") != tc.want || (tc.want && !strings.Contains(got, "Run tlmaccess once from Terminal")) {
				t.Errorf("LocalNetworkHint = %q, want a hint: %v", got, tc.want)
			}
		})
	}
}

func TestAFailedCommandPrintsTheHintOnALineAfterTheError(t *testing.T) {
	const refused = "dial tcp 10.0.0.5:443: connect: no route to host"
	tests := []struct {
		name, goos string
		hint       bool
	}{
		{"mac, no terminal", "darwin", true},
		{"linux", "linux", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var w bytes.Buffer
			reportError(&w, tc.goos, refused, false)
			lines := strings.Split(strings.TrimSuffix(w.String(), "\n"), "\n")
			wantLines := 1
			if tc.hint {
				wantLines = 2
			}
			if lines[0] != "tlmaccess: "+refused || len(lines) != wantLines {
				t.Errorf("reportError printed %q, want the error line and a hint line: %v", w.String(), tc.hint)
			}
		})
	}
}
