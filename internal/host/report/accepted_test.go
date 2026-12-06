//go:build unix

package report

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/platform"
)

func TestAcceptedReadsTheLoginThatOpenedAConnection(t *testing.T) {
	const (
		fp   = "SHA256:eTVRYpQ8dRqXaHbpVz3FWKJxZAeUfS7cAxEA2gTSTBY"
		caFP = "SHA256:iTtp/sB1K8cPtWg3ImoZY+7NExTGH4+rm20W2yfuWZI"
		tail = "-- cursor: " + cursor2 + "\n"
		cert = "1700000020.123456 s2 sshd-session[4]: Accepted publickey for dev from 192.0.2.10 port 50222 ssh2: ED25519-CERT " + fp +
			" ID alice/req1 (serial 7) CA ED25519 " + caFP + "\n"
		escaped = "1700000020.123456 s2 sshd-session[4]: Accepted publickey for dev from 192.0.2.10 port 50222 ssh2: ED25519-CERT " + fp +
			` ID a\\b\tc\303\251 (serial 7) CA ED25519 ` + caFP + "\n"
		forged = "1700000020.123456 s2 sshd-session[4]: Accepted publickey for dev from 192.0.2.10 port 50222 ssh2: ED25519-CERT " + fp +
			" ID a (serial 9) CA ED25519 SHA256:forged, signature count = 1 (serial 7) CA ED25519 " + caFP + "\n"
		skCert = "1700000020.123456 s2 sshd-session[4]: Accepted publickey for dev from 192.0.2.10 port 50222 ssh2: ED25519-SK-CERT " + fp +
			" ID alice/req1 (serial 7) CA ED25519 " + caFP + ", signature count = 12\n"
		plain = "1700000021.000001 s2 sshd-session[4]: Accepted publickey for dev from 192.0.2.10 port 50222 ssh2: ED25519 " + fp + "\n"
		other = "1700000022.000001 s2 sshd-session[4]: Accepted password for dev from 192.0.2.10 port 50222 ssh2\n"
	)
	start := time.Unix(1_700_000_010, 0)
	errRead := errors.New("exit status 1")
	journal := func(out string, err error) func(*[]string) Reader {
		return func(args *[]string) Reader { return journalReader(out, err, args) }
	}
	for _, c := range []struct {
		name    string
		reader  func(args *[]string) Reader
		start   time.Time
		want    Acceptance
		wantOK  bool
		wantErr error
		wantRun bool
	}{
		{"a certificate login", journal(other+cert+tail, nil), start, Acceptance{Key: fp, Cert: true, CA: caFP, ID: "alice/req1", Serial: 7}, true, nil, true},
		{"a certificate ID that sshd escaped", journal(escaped+tail, nil), start, Acceptance{Key: fp, Cert: true, CA: caFP, ID: "a\\b\tcé", Serial: 7}, true, nil, true},
		{"a key ID that names another CA and serial", journal(forged+tail, nil), start, Acceptance{Key: fp, Cert: true, CA: caFP, ID: "a (serial 9) CA ED25519 SHA256:forged, signature count = 1", Serial: 7}, true, nil, true},
		{"a security key's certificate login", journal(skCert+tail, nil), start, Acceptance{Key: fp, Cert: true, CA: caFP, ID: "alice/req1", Serial: 7}, true, nil, true},
		{"a plain key login", journal(plain+tail, nil), start, Acceptance{Key: fp}, true, nil, true},
		{"a login that was not by key", journal(other+tail, nil), start, Acceptance{}, false, nil, true},
		{"no line in the window", journal("", nil), start, Acceptance{}, false, nil, true},
		{"2 logins for 1 pid", journal(cert+plain+tail, nil), start, Acceptance{}, false, nil, true},
		{"a journal that cannot be read", journal("", errRead), start, Acceptance{}, false, errRead, true},
		{"a process whose start is unknown", journal(cert+tail, nil), time.Time{}, Acceptance{}, false, errNoProcess, false},
		{"a log file, whose lines any process can write", func(a *[]string) Reader {
			r := journalReader(cert+tail, nil, a)
			r.Log = platform.LoginLog{File: "/var/log/auth.log"}
			return r
		}, start, Acceptance{}, false, ErrClaimsOnly, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var args []string
			got, ok, err := c.reader(&args).Accepted(t.Context(), 4, c.start)
			if got != c.want || ok != c.wantOK || !errors.Is(err, c.wantErr) {
				t.Fatalf("Accepted = %+v, %v, %v; want %+v, %v, %v", got, ok, err, c.want, c.wantOK, c.wantErr)
			}
			if (args != nil) != c.wantRun {
				t.Fatalf("journalctl ran as %v, want it to run: %v", args, c.wantRun)
			}
			if !c.wantRun {
				return
			}
			for _, m := range []string{"_PID=4", "--since=@1700000010", "_UID=0", "_TRANSPORT=syslog", "_EXE=/usr/sbin/sshd", "_EXE=/usr/lib/openssh/sshd-session"} {
				if !slices.Contains(args, m) {
					t.Errorf("journalctl %v lacks %q", args, m)
				}
			}
		})
	}
}
