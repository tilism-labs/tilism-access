//go:build unix

package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/lockout"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
)

func TestEnrolJudgeAnswersOnlyWhatTheHostShowed(t *testing.T) {
	const person = "aarajh:x:1000:1000::/home/aarajh:/bin/bash"
	shells := fstest.MapFS{"bin/bash": {Mode: 0o755}, "usr/sbin/nologin": {Mode: 0o755}}
	errSSHD := errors.New("sshd -T failed")
	for _, tc := range []struct {
		name     string
		sshd     map[string]string
		sshdErr  error
		refused  error
		entry    string
		notLocal bool
		resolved string
		session  string
		krl      error
		want     EnrolFacts
		wantWhy  string
		wantErr  error
	}{
		{name: "a host whose sshd lets root in, enrolled from a local account",
			want: EnrolFacts{RootLogin: hostanchor.RootDirect, InstallUser: "aarajh", KRLListing: true}},
		{name: "a host whose sshd lets only tlmaccess-root in", sshd: map[string]string{"root": "PermitRootLogin no turns its key logins away"},
			want: EnrolFacts{RootLogin: hostanchor.RootAccount, InstallUser: "aarajh", KRLListing: true}},
		{name: "a host whose AllowUsers lists neither",
			sshd:    map[string]string{"root": "PermitRootLogin no turns its key logins away", "tlmaccess-root": "AllowUsers does not list it (/etc/ssh/sshd_config line 12)"},
			want:    EnrolFacts{RootLogin: hostanchor.RootBlocked, InstallUser: "aarajh", KRLListing: true},
			wantWhy: "and tlmaccess-root can't, since AllowUsers does not list it (/etc/ssh/sshd_config line 12)"},
		{name: "a host whose sshd lets root in, given a session that is not 2 addresses and 2 ports", session: "192.0.2.1 50000 192.0.2.10",
			want: EnrolFacts{RootLogin: hostanchor.RootAccount, InstallUser: "aarajh", KRLListing: true}},
		{name: "a host whose tlmaccess-root has a way in of its own", sshd: map[string]string{"root": "PermitRootLogin no turns its key logins away"},
			refused: accounts.ErrOwnLogin, want: EnrolFacts{RootLogin: hostanchor.RootBlocked, InstallUser: "aarajh", KRLListing: true},
			wantWhy: "tilism can't make it its root account: " + accounts.ErrOwnLogin.Error()},
		{name: "a host with no root account", sshdErr: fmt.Errorf("%w: root", lockout.ErrNoAccount),
			want: EnrolFacts{RootLogin: hostanchor.RootBlocked, InstallUser: "aarajh", KRLListing: true}, wantWhy: "no account named root"},
		{name: "a host whose sshd -T fails", sshdErr: errSSHD, wantErr: errSSHD},
		{name: "a sudo user that only a directory serves", notLocal: true, want: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}},
		{name: "a sudo user whose local line a directory's entry of the same name wins over", resolved: "aarajh:*:1000:1000::/home/aarajh:/bin/bash",
			want: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}},
		{name: "a sudo user with a service uid", entry: "aarajh:x:33:33::/var/www:/bin/bash", want: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}},
		{name: "a sudo user whose login shell ends every login", entry: "aarajh:x:1000:1000::/home/aarajh:/usr/sbin/nologin",
			want: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}},
		{name: "a host whose ssh-keygen lists no KRL", krl: fmt.Errorf("%w: list an empty list", generation.ErrNoKRLListing),
			want: EnrolFacts{RootLogin: hostanchor.RootDirect, InstallUser: "aarajh"}},
		{name: "a host whose scratch for the KRL check can't be made", krl: errSSHD, wantErr: errSSHD},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := enrolJudge{
				keyLogin:    func(_ context.Context, name string, _ lockout.Peer) (string, error) { return tc.sshd[name], tc.sshdErr },
				rootAccount: func(context.Context, string) error { return tc.refused },
				passwd: func(string) (string, bool, error) {
					if tc.notLocal {
						return "", false, nil
					}
					return cmp.Or(tc.entry, person), true, nil
				},
				getent: func(context.Context, string) (string, bool, error) {
					return cmp.Or(tc.resolved, tc.entry, person), true, nil
				},
				regularUIDs: func() (int, int, error) { return 1000, 60000, nil },
				shell:       lockout.Checker{Config: sshdconf.Reader{FS: shells}}.ShellProblem,
				krlListing:  func(context.Context) error { return tc.krl },
			}
			got, err := j.judge(t.Context(), "aarajh", cmp.Or(tc.session, "192.0.2.1 50000 192.0.2.10 22"))
			why := got.RootLoginWhy
			got.RootLoginWhy = ""
			if got != tc.want || !strings.Contains(why, tc.wantWhy) || (why == "") != (tc.wantWhy == "") || !errors.Is(err, tc.wantErr) || (err == nil) != (tc.wantErr == nil) {
				t.Errorf("judge = %+v with the reason %q, %v; want %+v with a reason that holds %q, %v", got, why, err, tc.want, tc.wantWhy, tc.wantErr)
			}
		})
	}
}
