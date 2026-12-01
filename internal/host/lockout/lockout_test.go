package lockout

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned/rootownedtest"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// The candidate config goes through runner's pin, which wants a file in a directory that only root can replace.
func TestMain(m *testing.M) {
	cleanup, err := rootownedtest.UseFixtureRoot(rootowned.Problem)
	if err != nil {
		panic(err)
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}

const (
	sshdConfig = "/etc/ssh/sshd_config"
	dropIn     = "/etc/ssh/sshd_config.d/10-tlmaccess.conf"
	hostConf   = "/etc/ssh/sshd_config.d/05-host.conf"
	stage      = "/var/lib/tlmaccess/gen/g1.staging"
	deployOnly = "/usr/bin/deploy-only"
	ownDropIn  = "AuthorizedKeysFile " + stage + "/keys/%u\nRevokedKeys " + stage + "/revoked.krl\nExposeAuthInfo yes\n"
)

var admits = map[string]string{
	"authorizedkeysfile":    stage + "/keys/%u",
	"revokedkeys":           stage + "/revoked.krl",
	"permitrootlogin":       "prohibit-password",
	"pubkeyauthentication":  "yes",
	"authenticationmethods": "any",
	"forcecommand":          "none",
	"maxsessions":           "10",
	"chrootdirectory":       "none",
	"permittty":             "yes",
	"pubkeyacceptedalgorithms": "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,sk-ssh-ed25519@openssh.com," +
		"sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256",
	"casignaturealgorithms": "ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512",
	"pubkeyauthoptions":     "none",
	"hostkeyalgorithms":     "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519",
}

func sshdT(set map[string]string) []byte {
	t := maps.Clone(admits)
	maps.Copy(t, set)
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(t)) {
		for v := range strings.SplitSeq(t[k], "\n") {
			b.WriteString(k + " " + v + "\n")
		}
	}
	return []byte(b.String())
}

func host(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for p, text := range map[string]string{
		sshdConfig: "Include /etc/ssh/sshd_config.d/*.conf\n", hostConf: "AuthorizedKeysFile .ssh/authorized_keys\n",
		"/etc/nsswitch.conf": "passwd: files\ngroup: files\n", "/bin/sh": "", "/usr/sbin/nologin": "", deployOnly: "",
	} {
		mode := os.FileMode(0o755)
		if strings.HasPrefix(p, "/etc/") {
			mode = 0o644
		}
		must(t, os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)) //nolint:gosec // G301: a test fixture
		must(t, os.WriteFile(filepath.Join(root, p), []byte(text), mode))
	}
	return root
}

func TestCheckRefusesALoginThatSshdOrTheAccountWouldShutOut(t *testing.T) {
	const deploy = "deploy:x:1000:1000::/home/deploy:/bin/sh"
	const sftpOnly = "deploy:x:1000:1000::/home/deploy:/usr/sbin/nologin"
	const directory = "passwd: files sss\ngroup: files\n"
	owner := Login{Account: "deploy", Owner: true, KeyTypes: []string{loginCertType}, CATypes: []string{ssh.KeyAlgoSKECDSA256}}
	agent := Login{Account: "deploy"}
	required := Login{Account: "deploy", Owner: true, Required: true}
	emergency := func(keyType string) Login { return Login{Account: "deploy", Owner: true, KeyTypes: []string{keyType}} }
	for _, tc := range []struct {
		name     string
		login    Login
		more     []Login
		entry    string
		exit     int
		nsswitch string
		groups   []string
		set      map[string]string
		dropIn   string
		fail     string
		want     error
		text     string
		danger   string
	}{
		{name: "a host that lets the account in", entry: deploy},
		{name: "PermitRootLogin no for root", login: Login{Account: "root", Owner: true}, entry: "root:x:0:0::/root:/bin/sh",
			set: map[string]string{"permitrootlogin": "no"}, want: ErrRefused, text: "PermitRootLogin no"},
		{name: "PubkeyAuthentication no", entry: deploy, set: map[string]string{"pubkeyauthentication": "no"}, want: ErrRefused, text: "PubkeyAuthentication"},
		{name: "a DenyUsers pattern that matches it", entry: deploy, set: map[string]string{"denyusers": "dep*"}, want: ErrRefused, text: "DenyUsers"},
		{name: "an AllowUsers that does not list it", entry: deploy, set: map[string]string{"allowusers": "aaraj"}, want: ErrRefused, text: "AllowUsers"},
		{name: "entries with a host part, which hold for some clients only", entry: deploy,
			set: map[string]string{"allowusers": "deploy@192.0.2.1", "denyusers": "deploy@198.51.100.0/24"}},
		{name: "a quoted DenyGroups entry that names a group whose name has a space", entry: deploy, groups: []string{"deploy", "domain admins"},
			set: map[string]string{"denygroups": "domain admins"}, want: ErrRefused, text: "DenyGroups"},
		{name: "an AllowGroups that lists none of its groups", entry: deploy, groups: []string{"deploy"}, set: map[string]string{"allowgroups": "wheel"}, want: ErrRefused, text: "AllowGroups"},
		{name: "a login shell that is not there", entry: "deploy:x:1000:1000::/home/deploy:/bin/gone", want: ErrRefused, text: "not there"},
		{name: "a login shell that is not executable", entry: "deploy:x:1000:1000::/home/deploy:" + sshdConfig, want: ErrRefused, text: "not an executable"},
		{name: "a login shell that is not there under a ChrootDirectory, which sshd does not judge", entry: "deploy:x:1000:1000::/home/deploy:/bin/gone",
			set: map[string]string{"chrootdirectory": "/srv/jail"}, want: ErrTrapped, text: "ChrootDirectory"},
		{name: "a PubkeyAcceptedAlgorithms without the login certificate's type", entry: deploy,
			set: map[string]string{"pubkeyacceptedalgorithms": "ssh-ed25519,sk-ssh-ed25519@openssh.com"}, want: ErrRefused, text: "PubkeyAcceptedAlgorithms"},
		{name: "an emergency RSA key under a PubkeyAcceptedAlgorithms with rsa-sha2-512 and no ssh-rsa", login: emergency(ssh.KeyAlgoRSA), entry: deploy,
			set: map[string]string{"pubkeyacceptedalgorithms": "ssh-ed25519,rsa-sha2-512"}},
		{name: "an emergency RSA key under a PubkeyAcceptedAlgorithms with rsa-sha2-256 and not rsa-sha2-512, which the client signs with first", login: emergency(ssh.KeyAlgoRSA), entry: deploy,
			set: map[string]string{"pubkeyacceptedalgorithms": "ssh-ed25519,rsa-sha2-256"}, want: ErrRefused, text: "PubkeyAcceptedAlgorithms"},
		{name: "a CASignatureAlgorithms without an admin key's algorithm", entry: deploy,
			set: map[string]string{"casignaturealgorithms": "ssh-ed25519,rsa-sha2-512"}, want: ErrRefused, text: "CASignatureAlgorithms"},
		{name: "an RSA admin key under a CASignatureAlgorithms with rsa-sha2-512, which signs its certificates", login: Login{Account: "deploy", Owner: true, CATypes: []string{ssh.KeyAlgoRSA}},
			entry: deploy, set: map[string]string{"casignaturealgorithms": "ssh-ed25519,rsa-sha2-512"}},
		{name: "PubkeyAuthOptions verify-required with an emergency security key", login: emergency(ssh.KeyAlgoSKED25519), entry: deploy,
			set: map[string]string{"pubkeyauthoptions": "verify-required"}, want: ErrRefused, text: "verify-required"},
		{name: "PubkeyAuthOptions touch-required with an emergency security key, which signs with a touch", login: emergency(ssh.KeyAlgoSKED25519), entry: deploy,
			set: map[string]string{"pubkeyauthoptions": "touch-required"}},
		{name: "a ForceCommand that ends every login", entry: deploy, set: map[string]string{"forcecommand": "/usr/sbin/nologin"}, want: ErrTrapped, text: "ends every login"},
		{name: "a quoted ForceCommand that ends every login", entry: deploy, set: map[string]string{"forcecommand": `"/bin/false" -x`}, want: ErrTrapped, text: "ends every login"},
		{name: "a ForceCommand of a program that is not there", entry: deploy, set: map[string]string{"forcecommand": "/usr/local/bin/gone --now"}, want: ErrTrapped, text: "not there"},
		{name: "a working ForceCommand on a way in of the owner's", entry: deploy, set: map[string]string{"forcecommand": deployOnly}, want: ErrTrapped, text: "must reach"},
		{name: "a working ForceCommand on an account that is not the owner's", login: agent, entry: deploy, set: map[string]string{"forcecommand": deployOnly}},
		{name: "MaxSessions 0", entry: deploy, set: map[string]string{"maxsessions": "0"}, want: ErrTrapped, text: "MaxSessions"},
		{name: "a ChrootDirectory", entry: deploy, set: map[string]string{"chrootdirectory": "/srv/jail"}, want: ErrTrapped, text: "ChrootDirectory"},
		{name: "PermitTTY no", entry: deploy, set: map[string]string{"permittty": "no"}, want: ErrTrapped, text: "PermitTTY"},
		{name: "an AuthenticationMethods that asks for a password after the key", entry: deploy,
			set: map[string]string{"authenticationmethods": "publickey,password"}, want: ErrTrapped, text: "AuthenticationMethods"},
		{name: "a login shell that ends every login", entry: sftpOnly, want: ErrTrapped, text: "login shell"},
		{name: "an sftp-only account by its login shell that is not the owner's", login: agent, entry: sftpOnly, danger: "deploy: its login shell ends every login"},
		{name: "a host file that sets AuthorizedKeysFile first", entry: deploy, set: map[string]string{"authorizedkeysfile": ".ssh/authorized_keys"},
			want: ErrOverridden, text: "AuthorizedKeysFile for deploy, since " + hostConf + " line 1 sets it first"},
		{name: "a HostCertificate list without the drop-in's first", entry: deploy, set: map[string]string{"hostcertificate": stage + "/b-cert.pub\n/etc/ssh/host-cert.pub"},
			dropIn: ownDropIn + "HostCertificate " + stage + "/a-cert.pub\nHostCertificate " + stage + "/b-cert.pub\n", want: ErrOverridden, text: "HostCertificate"},
		{name: "a HostKeyAlgorithms without the host certificate's algorithm, with a HostCertificate in the drop-in", entry: deploy,
			dropIn: ownDropIn + "HostCertificate " + stage + "/host-cert.pub\n",
			set:    map[string]string{"hostcertificate": stage + "/host-cert.pub", "hostkeyalgorithms": "ssh-ed25519,rsa-sha2-512"}, want: ErrOverridden, text: "HostKeyAlgorithms"},
		{name: "a HostKeyAlgorithms without the host certificate's algorithm, with no HostCertificate in the drop-in", entry: deploy,
			set: map[string]string{"hostkeyalgorithms": "ssh-ed25519"}},
		{name: "an sshd -T that fails", entry: deploy, fail: "sshd", want: ErrUnjudged},
		{name: "a name service that fails", entry: deploy, fail: "getent", want: ErrUnjudged},
		{name: "a root or emergency keys' account that the host does not have", login: required,
			want: ErrRefused, text: "deploy: the host has no such account, so the owner's keys for it reach nothing; create the account on the host and publish again"},
		{name: "an admin account that the host does not have, as an approval grant's can be, which a widening applies with", danger: "deploy: the host has no such account"},
		{name: "an agent's account that the host does not have, which AllowUsers would refuse", login: agent, set: map[string]string{"allowusers": "aaraj"}},
		{name: "an agent's account that a directory host has no entry for", login: agent, nsswitch: directory, danger: "deploy: getent passwd"},
		{name: "a root or emergency keys' account that a directory host has no entry for", login: required, nsswitch: directory, want: ErrUnjudged, text: "deploy: getent passwd"},
		{name: "an admin account that a directory host has no entry for", nsswitch: directory, danger: "the host cannot tell whether it has deploy, "},
		{name: "an entry that does not parse for another account than the owner's", more: []Login{{Account: "ops"}},
			entry: deploy + "\nops:*:1001:1001:Ops: CI:/home/ops:/bin/sh", danger: "ops: getent passwd ops: not a passwd entry"},
		{name: "an owner's name that getent printed twice", more: []Login{{Account: "app"}},
			entry: "app:x:1001:1001:a\n" + deploy + "\n" + sftpOnly, want: ErrUnjudged, text: "deploy: getent printed 2 entries"},
		{name: "an account that getent found and exited 0 without printing", more: []Login{{Account: "ops"}}, entry: deploy, danger: "ops: nss: getent found a key"},
		{name: "an account that a directory host's getent could not find beside one that it printed", more: []Login{{Account: "ops"}},
			nsswitch: directory, entry: deploy, exit: 2, danger: "ops: getent passwd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := host(t)
			if tc.nsswitch != "" {
				must(t, os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte(tc.nsswitch), 0o644)) //nolint:gosec // G306: a test fixture
			}
			login := tc.login
			if login.Account == "" {
				login = owner
			}
			f := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
				switch {
				case c.Name == tc.fail:
					return nil, runnertest.Exit{Code: 1}
				case c.Name == "sshd":
					return sshdT(tc.set), nil
				case c.Name == "id":
					return []byte(strings.Join(gids(tc.groups), " ") + "\n"), nil
				case c.Args[0] == "group":
					var b strings.Builder
					for i, g := range tc.groups {
						fmt.Fprintf(&b, "%s:x:%d:\n", g, 1000+i)
					}
					return []byte(b.String()), nil
				case tc.entry == "":
					return nil, runnertest.Exit{Code: 2}
				}
				var status error
				if tc.exit != 0 {
					status = runnertest.Exit{Code: tc.exit}
				}
				return []byte(tc.entry + "\n"), status
			}}
			drop := tc.dropIn
			if drop == "" {
				drop = ownDropIn
			}
			c := Checker{Run: f, Config: sshdconf.Reader{FS: regfile.FS(root), Main: sshdConfig, DropIn: dropIn}}
			dangers, err := c.Check(t.Context(), candidate(t), []byte(drop), append([]Login{login}, tc.more...))
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.text) {
				t.Errorf("Check = %v; want %v that says %q", err, tc.want, tc.text)
			}
			if tc.danger == "" && len(dangers) > 0 || tc.danger != "" && (len(dangers) != 1 || !strings.Contains(dangers[0], tc.danger)) {
				t.Errorf("Check's danger lines = %q; want 1 that says %q (none for no text)", dangers, tc.danger)
			}
		})
	}
}

func TestCheckJudgesEveryAccountUnderOneDeadlineAndRefusesWhenItPasses(t *testing.T) {
	var deadlines []time.Time
	f := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
		d, _ := c.Ctx.Deadline()
		deadlines = append(deadlines, d)
		switch {
		case c.Name == "getent":
			return []byte("deploy:x:1000:1000::/home/deploy:/bin/sh\nops:x:1001:1001::/home/ops:/bin/sh\n"), nil
		case c.Args[len(c.Args)-1] == "user=ops,host=localhost,addr=127.0.0.1":
			<-c.Ctx.Done()
			return nil, c.Ctx.Err()
		}
		return sshdT(nil), nil
	}}
	c := Checker{Run: f, Config: sshdconf.Reader{FS: regfile.FS(host(t)), Main: sshdConfig, DropIn: dropIn}, timeout: 50 * time.Millisecond}
	_, err := c.Check(t.Context(), candidate(t), []byte(ownDropIn), []Login{{Account: "deploy", Owner: true}, {Account: "ops"}})
	if !errors.Is(err, ErrUnjudged) || len(deadlines) != 3 || slices.ContainsFunc(deadlines, func(d time.Time) bool { return !d.Equal(deadlines[0]) }) {
		t.Errorf("Check = %v, with the deadlines %v; want ErrUnjudged, and 3 programs under 1 deadline", err, deadlines)
	}
}

func TestRevocationsNamesTheAccountsThatSshdCouldNotBeAskedAbout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fail   bool
		danger string
	}{
		{"an sshd -T that fails", true, "for deploy cannot be told"},
		{"the drop-in's RevokedKeys", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &runnertest.Fake{Script: func(runner.Cmd) ([]byte, error) {
				if tc.fail {
					return nil, runnertest.Exit{Code: 1}
				}
				return sshdT(nil), nil
			}}
			c := Checker{Run: f, Config: sshdconf.Reader{FS: regfile.FS(host(t)), Main: sshdConfig, DropIn: dropIn}}
			dangers := c.Revocations(t.Context(), candidate(t), []byte(ownDropIn), []Login{{Account: "deploy"}})
			if tc.danger == "" && len(dangers) > 0 || tc.danger != "" && (len(dangers) != 1 || !strings.Contains(dangers[0], tc.danger)) {
				t.Errorf("Revocations = %q; want 1 line that says %q (none for no text)", dangers, tc.danger)
			}
		})
	}
}

func TestRevocationsFlagsAnOwnersWayInThatTheHostLacksOrCannotTellOf(t *testing.T) {
	const deploy = "deploy:x:1000:1000::/home/deploy:/bin/sh"
	owner := Login{Account: "deploy", Owner: true}
	for _, tc := range []struct {
		name     string
		logins   []Login
		entry    string
		exit     int
		fail     bool
		hang     bool
		nsswitch string
		danger   string
	}{
		{name: "an owner's account that the host lacks", danger: "deploy: the host has no such account, so the owner's keys for it reach nothing; create the account"},
		{name: "an owner's account that the host has", entry: deploy},
		{name: "an agent's account that the host lacks", logins: []Login{{Account: "deploy"}}},
		{name: "an owner's account that a directory host has no entry for, beside one that it printed", logins: []Login{owner, {Account: "ops", Owner: true}},
			entry: deploy, exit: 2, nsswitch: "passwd: files sss\ngroup: files\n", danger: "the host cannot tell whether it has ops, "},
		{name: "a name service that fails, which is not an account that the host lacks", fail: true, danger: "the host cannot tell whether it has deploy, "},
		{name: "a name service that hangs, after sshd -T was asked", hang: true, danger: "the host cannot tell whether it has deploy, "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := host(t)
			if tc.nsswitch != "" {
				must(t, os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte(tc.nsswitch), 0o644)) //nolint:gosec // G306: a test fixture
			}
			f := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
				switch {
				case c.Name == "sshd":
					return sshdT(nil), c.Ctx.Err()
				case tc.hang:
					<-c.Ctx.Done()
					return nil, c.Ctx.Err()
				case tc.fail:
					return nil, runnertest.Exit{Code: 1}
				case tc.entry == "":
					return nil, runnertest.Exit{Code: 2}
				}
				var status error
				if tc.exit != 0 {
					status = runnertest.Exit{Code: tc.exit}
				}
				return []byte(tc.entry + "\n"), status
			}}
			c := Checker{Run: f, Config: sshdconf.Reader{FS: regfile.FS(root), Main: sshdConfig, DropIn: dropIn}}
			if tc.hang {
				c.timeout = 50 * time.Millisecond
			}
			logins := tc.logins
			if logins == nil {
				logins = []Login{owner}
			}
			dangers := c.Revocations(t.Context(), candidate(t), []byte(ownDropIn), logins)
			if tc.danger == "" && len(dangers) > 0 || tc.danger != "" && (len(dangers) != 1 || !strings.Contains(dangers[0], tc.danger)) {
				t.Errorf("Revocations = %q; want 1 line that says %q (none for no text)", dangers, tc.danger)
			}
		})
	}
}

func TestLoginsAreTheAccountsWithALineAndMarkTheOwnersWaysIn(t *testing.T) {
	accounts, err := bundle.NewEntries(bundle.Entry[bundle.Account]{Name: "ops", Value: bundle.Account{AdminPrincipals: bundle.NewList("adm@s1")}})
	must(t, err)
	adminKeys := bundle.NewList("sk-ecdsa-sha2-nistp256@openssh.com AAAA a", "ssh-ed25519 AAAA b", "ssh-ed25519 AAAA c")
	line := render.File{Data: []byte("cert-authority ...\n"), Mode: render.FileMode}
	for _, tc := range []struct {
		name  string
		g     bundle.Grants
		files []string
		want  []Login
	}{
		{"a host with a root account", bundle.Grants{RootAccount: "tlmroot", BreakGlassAccount: "aaraj", BreakGlass: bundle.NewList("ssh-rsa AAAA k"), Accounts: accounts, AdminKeys: adminKeys},
			[]string{"aaraj", "deploy", "ops", "tlmroot"},
			[]Login{{Account: "aaraj", Owner: true, Required: true, KeyTypes: []string{ssh.KeyAlgoRSA}}, {Account: "deploy"},
				{Account: "ops", Owner: true, KeyTypes: []string{loginCertType}, CATypes: []string{ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoED25519}},
				{Account: "tlmroot", Owner: true, Required: true}}},
		{"a host that logs root in directly and has no emergency keys", bundle.Grants{}, []string{"deploy", "root"},
			[]Login{{Account: "deploy"}, {Account: "root", Owner: true, Required: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := render.Output{Files: map[string]render.File{render.DropInFile: line, "keys/empty": {Mode: render.FileMode}}}
			for _, a := range tc.files {
				out.Files["keys/"+a] = line
			}
			if got := Logins(tc.g, out); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Logins = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestKeyLoginRefusalNamesTheLineThatTurnsTheAccountAway(t *testing.T) {
	const rootEntry = "root:x:0:0::/root:/bin/sh"
	for _, tc := range []struct {
		name     string
		account  string
		entry    string
		conf     string
		set      map[string]string
		from     Peer
		loopback map[string]string
		nsswitch string
		fail     string
		want     string
		wantErr  error
	}{
		{name: "root on a host that lets root in by key", account: "root", entry: rootEntry},
		{name: "root on a host that has no root account, which apply does not make", account: "root", wantErr: ErrNoAccount},
		{name: "root under a PermitRootLogin no of a host file", account: "root", entry: rootEntry, conf: "PermitRootLogin no\n",
			set: map[string]string{"permitrootlogin": "no"}, want: "PermitRootLogin no turns its key logins away (" + hostConf + " line 1)"},
		{name: "root from the owner's address under a Match Address block that lets root in only from 127.0.0.1", account: "root", entry: rootEntry,
			conf: "PermitRootLogin no\nMatch Address 127.0.0.1\n\tPermitRootLogin prohibit-password\n", set: map[string]string{"permitrootlogin": "no"},
			loopback: map[string]string{}, from: Peer{Client: netip.MustParseAddr("192.0.2.1"), Server: netip.MustParseAddr("192.0.2.10"), Port: 22},
			want: "PermitRootLogin no turns its key logins away (" + hostConf + " line 1)"},
		{name: "root from the owner's address under an AllowUsers that lists root only from 127.0.0.1", account: "root", entry: rootEntry,
			conf: "AllowUsers root@127.0.0.1 ops\n", set: map[string]string{"allowusers": "root@127.0.0.1\nops"},
			from: Peer{Client: netip.MustParseAddr("192.0.2.1"), Server: netip.MustParseAddr("192.0.2.10"), Port: 22},
			want: "AllowUsers does not list it (" + hostConf + " line 1)"},
		{name: "an account that the host lacks, which an AllowUsers does not list", account: "tlmaccess-root", conf: "AllowUsers aarajh\n",
			set: map[string]string{"allowusers": "aarajh"}, want: "AllowUsers does not list it (" + hostConf + " line 1)"},
		{name: "an account that the host lacks, under an AllowGroups that apply judges once it has made the account", account: "tlmaccess-root",
			set: map[string]string{"allowgroups": "wheel"}},
		{name: "tilism's root account once apply has made it, whose groups an AllowGroups lists none of", account: "tlmaccess-root",
			entry: "tlmaccess-root:x:1001:1001::/home/tlmaccess-root:/bin/sh", conf: "AllowGroups wheel\n",
			set: map[string]string{"allowgroups": "wheel"}, want: "AllowGroups lists none of its groups (" + hostConf + " line 1)"},
		{name: "an account that the host has, whose login shell ends every login", account: "tlmaccess-root",
			entry: "tlmaccess-root:x:1001:1001::/home/tlmaccess-root:/usr/sbin/nologin", want: "its login shell ends every login"},
		{name: "an account that a directory host has no entry for", account: "tlmaccess-root", nsswitch: "passwd: files sss\ngroup: files\n", wantErr: ErrUnjudged},
		{name: "an sshd -T that fails", account: "root", entry: rootEntry, fail: "sshd", wantErr: ErrUnjudged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := host(t)
			if tc.conf != "" {
				must(t, os.WriteFile(filepath.Join(root, hostConf), []byte(tc.conf), 0o644)) //nolint:gosec // G306: a test fixture
			}
			if tc.nsswitch != "" {
				must(t, os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte(tc.nsswitch), 0o644)) //nolint:gosec // G306: a test fixture
			}
			f := &runnertest.Fake{Script: func(c runner.Cmd) ([]byte, error) {
				switch {
				case c.Name == tc.fail:
					return nil, runnertest.Exit{Code: 1}
				case c.Name == "sshd" && tc.loopback != nil && strings.HasSuffix(c.Args[len(c.Args)-1], ",addr=127.0.0.1"):
					return sshdT(tc.loopback), nil
				case c.Name == "sshd":
					return sshdT(tc.set), nil
				case c.Name == "id":
					return []byte("1001\n"), nil
				case c.Args[0] == "group":
					return []byte("tlmaccess-root:x:1001:\n"), nil
				case tc.entry == "":
					return nil, runnertest.Exit{Code: 2}
				}
				return []byte(tc.entry + "\n"), nil
			}}
			c := Checker{Run: f, Config: sshdconf.Reader{FS: regfile.FS(root), Main: sshdConfig, DropIn: dropIn}}
			got, err := c.KeyLoginRefusal(t.Context(), sshdConfig, tc.account, tc.account == "tlmaccess-root", tc.from)
			if got != tc.want || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
				t.Errorf("KeyLoginRefusal = %q, %v; want %q, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func gids(groups []string) []string {
	out := make([]string, len(groups))
	for i := range groups {
		out[i] = fmt.Sprint(1000 + i)
	}
	return out
}

func candidate(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	must(t, os.Chmod(d, 0o755)) //nolint:gosec // G302: the fixture must be traversable
	return filepath.Join(d, runner.CheckFilePrefix+"config")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
