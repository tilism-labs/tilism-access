//go:build unix

package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/lockout"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
)

func TestEnrolJudgeAnswersOnlyWhatTheHostShowed(t *testing.T) {
	const person = "aarajh:x:1000:1000::/home/aarajh:/bin/bash"
	shells := fstest.MapFS{"bin/bash": {Mode: 0o755}, "usr/sbin/nologin": {Mode: 0o755}}
	errKRL := errors.New("the KRL check's scratch can't be made")
	for _, tc := range []struct {
		name     string
		entry    string
		notLocal bool
		resolved string
		krl      error
		want     EnrolFacts
		wantErr  error
	}{
		{name: "a host whose sshd lets root in, enrolled from a local account",
			want: EnrolFacts{RootLogin: hostanchor.RootDirect, InstallUser: "aarajh", KRLListing: true}},
		{name: "a sudo user that only a directory serves", notLocal: true, want: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}},
		{name: "a sudo user whose local line a directory's entry of the same name wins over", resolved: "aarajh:*:1000:1000::/home/aarajh:/bin/bash",
			want: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}},
		{name: "a sudo user with a service uid", entry: "aarajh:x:33:33::/var/www:/bin/bash", want: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}},
		{name: "a sudo user whose login shell ends every login", entry: "aarajh:x:1000:1000::/home/aarajh:/usr/sbin/nologin",
			want: EnrolFacts{RootLogin: hostanchor.RootDirect, KRLListing: true}},
		{name: "a host whose ssh-keygen lists no KRL", krl: fmt.Errorf("%w: list an empty list", generation.ErrNoKRLListing),
			want: EnrolFacts{RootLogin: hostanchor.RootDirect, InstallUser: "aarajh"}},
		{name: "a host whose scratch for the KRL check can't be made", krl: errKRL, wantErr: errKRL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := enrolJudge{
				keyLogin:    func(context.Context, string) ([]string, error) { return nil, nil },
				rootAccount: func(context.Context, string) error { return nil },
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
			got, err := j.judge(t.Context(), "aarajh")
			if got != tc.want || !errors.Is(err, tc.wantErr) || (err == nil) != (tc.wantErr == nil) {
				t.Errorf("judge = %+v, %v; want %+v, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestEnrolJudgesRootLoginForEveryConnectionAtOnce(t *testing.T) {
	const (
		sshdConfig  = "/etc/ssh/sshd_config"
		hostConf    = "/etc/ssh/sshd_config.d/05-host.conf"
		cleanShadow = "root:*:19000:0:99999:7:::"
	)
	atMaxAge := fmt.Sprintf("root:*:%d:0:30:7:::", time.Now().Unix()/(24*60*60)-30)
	for _, tc := range []struct {
		name      string
		conf      string
		sshd      map[string]string
		sshdFails bool
		usePAM    string
		pam       map[string]string
		noRoot    bool
		shadow    string
		refused   error
		want      hostanchor.RootLogin
		wantWhy   string
		wantErr   bool
	}{
		{name: "PermitRootLogin without-password and an AllowUsers that lists root, with no Match block, Ubuntu 26.04's stock PAM files and a root whose shadow entry lets it in",
			conf: "PermitRootLogin without-password\nAllowUsers aarajh flam root\n", usePAM: "yes", pam: stockPAM(t),
			sshd: map[string]string{"root": "permitrootlogin without-password\nallowusers aarajh\nallowusers flam\nallowusers root\n"}, want: hostanchor.RootDirect},
		{name: "a Match User block that lets root in where the global line does not, which sshd -T judges",
			conf: "PermitRootLogin no\nMatch User root\n\tPermitRootLogin prohibit-password\n", want: hostanchor.RootDirect},
		{name: "a PermitRootLogin no with a Match Address block that lets root in from loopback only",
			conf: "PermitRootLogin no\nMatch Address 127.0.0.1\n\tPermitRootLogin prohibit-password\n", want: hostanchor.RootAccount},
		{name: "a Match Address block that turns root away from some addresses",
			conf: "Match Address 192.0.2.0/24\n\tPermitRootLogin no\n", want: hostanchor.RootAccount},
		{name: "a DenyUsers entry for root with a host part",
			conf: "DenyUsers root@10.0.0.0/8\n", sshd: map[string]string{"root": "denyusers root@10.0.0.0/8\n", "tlmaccess-root": "denyusers root@10.0.0.0/8\n"},
			want: hostanchor.RootAccount},
		{name: "an AllowUsers whose every entry for root has a host part",
			conf: "AllowUsers root@192.0.2.1 tlmaccess-root\n",
			sshd: map[string]string{"root": "allowusers root@192.0.2.1\nallowusers tlmaccess-root\n", "tlmaccess-root": "allowusers root@192.0.2.1\nallowusers tlmaccess-root\n"},
			want: hostanchor.RootAccount},
		{name: "an AllowUsers entry for root with an empty host part, which matches no client",
			conf: "AllowUsers root@ tlmaccess-root\n",
			sshd: map[string]string{"root": "allowusers root@\nallowusers tlmaccess-root\n", "tlmaccess-root": "allowusers root@\nallowusers tlmaccess-root\n"},
			want: hostanchor.RootAccount},
		{name: "a Match LocalPort block that turns every key login away",
			conf: "Match LocalPort 2222\n\tPubkeyAuthentication no\n", want: hostanchor.RootBlocked,
			wantWhy: "neither root nor tlmaccess-root can log in with a key, since a Match block that depends on the connection sets pubkeyauthentication (" + hostConf + " line 2)"},
		{name: "an Include of a file that can't be read", conf: "Include /etc/ssh/host.d\n", want: hostanchor.RootBlocked,
			wantWhy: "neither root nor tlmaccess-root can log in with a key, since sshd's configuration can't be read at " + hostConf + " line 1"},
		{name: "Tilism Access's drop-in included inside a Match Address block", conf: "Match Address 192.0.2.0/24\n\tInclude /etc/ssh/sshd_config.d/10-tlmaccess.conf\n",
			want: hostanchor.RootBlocked, wantWhy: "a Match block that depends on the connection sets include (" + hostConf + " line 2)"},
		{name: "a Match Address block that only sets a harmless keyword", conf: "Match Address 192.0.2.0/24\n\tX11Forwarding no\n", want: hostanchor.RootDirect},
		{name: "a tlmaccess-root with a way in of its own", conf: "PermitRootLogin no\n", sshd: map[string]string{"root": "permitrootlogin no\n"},
			refused: accounts.ErrOwnLogin, want: hostanchor.RootBlocked, wantWhy: "Tilism Access can't make it its root account: " + accounts.ErrOwnLogin.Error()},
		{name: "every setting that turns either account away, with the ones that turn both away named once",
			conf: "PermitRootLogin no\nAllowUsers root\nMaxSessions 0\nMatch LocalPort 2222\n\tPubkeyAuthentication no\n",
			sshd: map[string]string{"root": "permitrootlogin no\nallowusers root\nmaxsessions 0\n", "tlmaccess-root": "allowusers root\nmaxsessions 0\n"}, want: hostanchor.RootBlocked,
			wantWhy: "neither root nor tlmaccess-root can log in with a key, since MaxSessions 0 lets no login open a session (" + hostConf + " line 3); " +
				"a Match block that depends on the connection sets pubkeyauthentication (" + hostConf + " line 5), " +
				"and root can't, since PermitRootLogin no turns its key logins away (" + hostConf + " line 1), " +
				"and tlmaccess-root can't, since AllowUsers does not list it (" + hostConf + " line 2)"},
		{name: "a pam_access in the account stack under UsePAM no", usePAM: "no", pam: map[string]string{"sshd": "account required pam_access.so\n"}, want: hostanchor.RootDirect},
		{name: "a pam_access in the account stack", usePAM: "yes", pam: map[string]string{"sshd": "account required pam_access.so\n"}, want: hostanchor.RootBlocked,
			wantWhy: "neither root nor tlmaccess-root can log in with a key, since PAM's account stack has pam_access, which can turn it away by where it logs in from (/etc/pam.d/sshd line 1)"},
		{name: "a pam_succeed_if that names rhost", usePAM: "yes", pam: map[string]string{"sshd": "account required pam_succeed_if.so rhost = 192.0.2.1\n"},
			want: hostanchor.RootBlocked, wantWhy: "has pam_succeed_if, which can turn it away by where it logs in from (/etc/pam.d/sshd line 1)"},
		{name: "a backslash before a blank line, which Linux-PAM 1.5 and 1.6 read differently", usePAM: "yes",
			pam:  map[string]string{"sshd": "account required pam_permit.so \\\n\naccount required pam_access.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has a line that goes on into a blank or comment line (/etc/pam.d/sshd line 1)"},
		{name: "a backslash on the last line of a file", usePAM: "yes", pam: map[string]string{"sshd": "account required pam_permit.so\naccount required pam_access.so \\\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has a line that goes on past the end of its file (/etc/pam.d/sshd line 2)"},
		{name: "a pam_succeed_if that names RHOST in capitals", usePAM: "yes", pam: map[string]string{"sshd": "account required pam_succeed_if.so RHOST =~ 10.*\n"},
			want: hostanchor.RootBlocked, wantWhy: "has pam_succeed_if, which can turn it away by where it logs in from (/etc/pam.d/sshd line 1)"},
		{name: "a pam_succeed_if whose condition is quoted in brackets", usePAM: "yes", pam: map[string]string{"sshd": "account required pam_succeed_if.so [rhost] =~ 10.*\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has a module argument with a bracket (/etc/pam.d/sshd line 1)"},
		{name: "a pam_listfile whose apply= names another user, whose PAM_IGNORE dies", usePAM: "yes", pam: map[string]string{"sshd": "account [success=ok ignore=die default=ignore] pam_listfile.so item=user sense=allow file=/etc/x apply=admin\naccount required pam_unix.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "turns it away at pam_listfile (/etc/pam.d/sshd line 1)"},
		{name: "a session pam_succeed_if that tests a netgroup against the origin", usePAM: "yes", pam: map[string]string{"sshd": "account required pam_permit.so\nsession required pam_succeed_if.so user innetgr admins\n"},
			want: hostanchor.RootBlocked, wantWhy: "pam_succeed_if, which can turn it away by where it logs in from (/etc/pam.d/sshd line 2)"},
		{name: "a module named by a path that may not be the module of its base name", usePAM: "yes", pam: map[string]string{"sshd": "-account sufficient /nonexistent/pam_permit.so\naccount required pam_deny.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has a module named by a path (/etc/pam.d/sshd line 1)"},
		{name: "a pam_listfile of ruser", usePAM: "yes", pam: map[string]string{"sshd": "account required pam_listfile.so item=ruser sense=deny file=/etc/deny\n"},
			want: hostanchor.RootBlocked, wantWhy: "has pam_listfile, which can turn it away by where it logs in from (/etc/pam.d/sshd line 1)"},
		{name: "a comment that ends in a backslash before a pam_access line", usePAM: "yes", pam: map[string]string{"sshd": "# old rule \\\naccount required pam_access.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "has pam_access, which can turn it away by where it logs in from (/etc/pam.d/sshd line 2)"},
		{name: "a backslash with blanks after it, which carries a rhost condition onto the next line", usePAM: "yes",
			pam:  map[string]string{"sshd": "account [success=ok default=ignore] pam_succeed_if.so user = root \\ \t\n\trhost = 192.0.2.1\naccount required pam_permit.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "has pam_succeed_if, which can turn it away by where it logs in from (/etc/pam.d/sshd line 1)"},
		{name: "a control that can't be resolved", usePAM: "yes", pam: map[string]string{"sshd": "account [success=1 default=leap] pam_unix.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has a control that can't be resolved (/etc/pam.d/sshd line 1)"},
		{name: "an @include in capitals, which Debian's PAM reads", usePAM: "yes",
			pam:  map[string]string{"sshd": "account required pam_permit.so\n@INCLUDE extra\n", "extra": "account required pam_access.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "has pam_access, which can turn it away by where it logs in from (/etc/pam.d/extra line 1)"},
		{name: "a pam_access in the session stack", usePAM: "yes", pam: map[string]string{"sshd": "account required pam_permit.so\nsession required pam_access.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's session stack has pam_access, which can turn it away by where it logs in from (/etc/pam.d/sshd line 2)"},
		{name: "a pam_exec in the session stack, whose program can read the remote host", usePAM: "yes",
			pam:  map[string]string{"sshd": "account required pam_permit.so\nsession optional pam_exec.so /usr/local/sbin/login-hook\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's session stack has pam_exec, which can turn it away by where it logs in from (/etc/pam.d/sshd line 2)"},
		{name: "a control whose value name is misspelt", usePAM: "yes", pam: map[string]string{"sshd": "account [success=1 new_authtok_reqd=done defualt=ignore] pam_unix.so\naccount requisite pam_deny.so\naccount required pam_permit.so\n"}, //nolint:misspell // the typo is the row's point
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has a control that can't be resolved (/etc/pam.d/sshd line 1)"},
		{name: "a control whose jump has a sign", usePAM: "yes", pam: map[string]string{"sshd": "account [success=+1 default=ignore] pam_unix.so\naccount requisite pam_deny.so\naccount required pam_permit.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has a control that can't be resolved (/etc/pam.d/sshd line 1)"},
		{name: "a done taken on a failure, which stays the stack's answer", usePAM: "yes", pam: map[string]string{"sshd": "account [success=ok default=done] pam_succeed_if.so user = admin\naccount required pam_permit.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack turns it away at pam_succeed_if (/etc/pam.d/sshd line 1)"},
		{name: "an account stack that can't be read", usePAM: "yes", want: hostanchor.RootBlocked, wantWhy: "PAM's account stack can't be read at /etc/pam.d/sshd"},
		{name: "an include outside the PAM directory", usePAM: "yes", pam: map[string]string{"sshd": "account include /etc/other\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has an include outside /etc/pam.d (/etc/pam.d/sshd line 1)"},
		{name: "an account stack whose every path reaches pam_deny", usePAM: "yes", pam: map[string]string{"sshd": "account requisite pam_deny.so\naccount required pam_permit.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack turns it away at pam_deny (/etc/pam.d/sshd line 1)"},
		{name: "a sufficient pam_nologin, which ignores root, before a pam_deny", usePAM: "yes",
			pam:  map[string]string{"sshd": "account [success=done default=ignore] pam_succeed_if.so user = admin\naccount sufficient pam_nologin.so\naccount required pam_deny.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack turns it away at pam_deny (/etc/pam.d/sshd line 3)"},
		{name: "a jump past the end of the account stack", usePAM: "yes",
			pam:  map[string]string{"sshd": "account required pam_permit.so\naccount [success=2 default=ignore] pam_unix.so\naccount requisite pam_deny.so\n"},
			want: hostanchor.RootBlocked, wantWhy: "PAM's account stack has a jump past its end (/etc/pam.d/sshd line 2)"},
		{name: "a root whose account expired, under the stock PAM files", usePAM: "yes", pam: stockPAM(t), shadow: "root:*:19000:0:99999:7::1:",
			refused: accounts.ErrOwnLogin, want: hostanchor.RootBlocked, wantWhy: "since root's account expired on 1970-01-02 (shadow's expire field is 1), and"},
		{name: "a root whose last password change is 0, under the stock PAM files", usePAM: "yes", pam: stockPAM(t), shadow: "root:*:0:0:99999:7:::",
			refused: accounts.ErrOwnLogin, want: hostanchor.RootBlocked, wantWhy: "since root must change its password (shadow's last change field is 0), and"},
		{name: "a root whose password is past its maximum age, under the stock PAM files", usePAM: "yes", pam: stockPAM(t), shadow: "root:*:1:0:1:7:::",
			refused: accounts.ErrOwnLogin, want: hostanchor.RootBlocked, wantWhy: "since root must change its password, which is past its maximum age (shadow's max field is 1 and its last change 1970-01-02), and"},
		{name: "a root whose password reaches its maximum age today, under the stock PAM files", usePAM: "yes", pam: stockPAM(t), shadow: atMaxAge,
			refused: accounts.ErrOwnLogin, want: hostanchor.RootBlocked, wantWhy: "since root must change its password, which is past its maximum age (shadow's max field is 30"},
		{name: "a root whose shadow entry doesn't parse, under the stock PAM files", usePAM: "yes", pam: stockPAM(t), shadow: "root:*:19000",
			refused: accounts.ErrOwnLogin, want: hostanchor.RootBlocked, wantWhy: "since root's shadow entry can't be read: it has 3 fields, not 9, or another account's name, and"},
		{name: "a host with no root account", noRoot: true, want: hostanchor.RootBlocked, wantWhy: "no account named root"},
		{name: "an sshd -T that fails", sshdFails: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			files := map[string]string{
				sshdConfig: "Include /etc/ssh/sshd_config.d/*.conf\n", hostConf: tc.conf, "/etc/nsswitch.conf": "passwd: files\ngroup: files\n", "/bin/sh": "",
			}
			for name, text := range tc.pam {
				files["/etc/pam.d/"+name] = text
			}
			for p, text := range files {
				if err := os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755); err != nil { //nolint:gosec // G301: a test fixture
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, p), []byte(text), 0o755); err != nil { //nolint:gosec // G306: a test fixture
					t.Fatal(err)
				}
			}
			if err := os.Mkdir(filepath.Join(root, "etc/ssh/host.d"), 0o755); err != nil { //nolint:gosec // G301: a test fixture
				t.Fatal(err)
			}
			fake := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
				switch {
				case c.Name == "sshd" && tc.sshdFails:
					return nil, runnertest.Exit{Code: 1}
				case c.Name == "sshd":
					user, _, _ := strings.Cut(strings.TrimPrefix(c.Args[len(c.Args)-1], "user="), ",")
					out := cmp.Or(tc.sshd[user], "permitrootlogin prohibit-password\n") + "authorizedkeysfile .ssh/authorized_keys\n"
					if tc.usePAM != "" {
						out += "usepam " + tc.usePAM + "\n"
					}
					return []byte(out), nil
				case c.Name == "getent" && c.Args[0] == "shadow":
					return []byte(cmp.Or(tc.shadow, cleanShadow) + "\n"), nil
				case c.Name == "getent" && c.Args[1] == "root" && !tc.noRoot:
					return []byte("root:x:0:0::/root:/bin/sh\n"), nil
				}
				return nil, runnertest.Exit{Code: 2}
			}}
			sshd := lockout.Checker{Run: fake, Config: sshdconf.Reader{FS: regfile.FS(root), Main: sshdConfig, DropIn: "/etc/ssh/sshd_config.d/10-tlmaccess.conf"}}
			j := enrolJudge{
				keyLogin: func(ctx context.Context, name string) ([]string, error) {
					return sshd.KeyLoginRefusal(ctx, sshdConfig, name, name == "tlmaccess-root")
				},
				rootAccount: func(context.Context, string) error { return tc.refused },
			}
			got, why, err := j.rootLogin(t.Context())
			if got != tc.want || !strings.Contains(why, tc.wantWhy) || (why == "") != (tc.wantWhy == "") || (err != nil) != tc.wantErr {
				t.Errorf("rootLogin = %q with the reason %q, %v; want %q with a reason that holds %q, failure %v", got, why, err, tc.want, tc.wantWhy, tc.wantErr)
			}
		})
	}
}

func stockPAM(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, name := range []string{"sshd", "common-account", "common-auth", "common-session", "common-password"} {
		text, err := os.ReadFile(filepath.Join("testdata", "pam.d", name)) //nolint:gosec // G304: a fixed name of the test's own testdata
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(text)
	}
	return files
}
