//go:build unix

package cmd

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/loginprobe"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/host/runner/runnertest"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

func probeHost(t *testing.T, passwd string) (accounts.Env, *runnertest.Fake) {
	t.Helper()
	f := &runnertest.Fake{Have: map[string]bool{"useradd": true, "id": true}}
	f.Script = func(c runner.Cmd) ([]byte, error) {
		switch {
		case c.Name == "getent" && passwd != "":
			return []byte(passwd + "\n"), nil
		case c.Name == "getent":
			return nil, runnertest.Exit{Code: 2}
		case c.Name == "id":
			return []byte("tlmaccess-probe\n"), nil
		}
		return nil, nil
	}
	tools := runner.NewTools(f)
	v := linux.OS(tools.Have).Variants[0]
	prof, err := platform.DecodeProfile(v.Profile)
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{"usr/sbin/nologin": {}}
	return accounts.Env{
		Runner: f, Tools: tools, Platform: v.New(prof, files, files),
		Host: fstest.MapFS{"etc/nsswitch.conf": {Data: []byte("passwd: files\n")}, "etc/shadow": {Data: []byte("tlmaccess-probe:*:19000:0:99999:7:::\n")}},
	}, f
}

func probeStore(t *testing.T, f state.Runner) *state.Store {
	t.Helper()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil { //nolint:gosec // G302: a state directory is traversable by its owner
		t.Fatal(err)
	}
	st, err := state.Open(stateDir, f, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAccounts(t.Context(), accounts.Record{Created: []string{"deploy"}}); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestProbeWhoseAccountStepHangsIsInconclusiveAtItsBound(t *testing.T) {
	host, f := probeHost(t, "")
	st := probeStore(t, f)
	f.Script = func(c runner.Cmd) ([]byte, error) {
		<-c.Ctx.Done()
		return nil, c.Ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	err := probe(ctx, host, st, 50*time.Millisecond, f, t.TempDir(), "/krl", "/etc/ssh/sshd_config")
	if took := time.Since(start); !errors.Is(err, loginprobe.ErrInconclusive) || took > 2*time.Second || strings.Contains(f.Log(), `start "sshd"`) {
		t.Errorf("probe = %v after %v, log:\n%s\nwant an inconclusive probe within 2 s and no sshd", err, took, f.Log())
	}
}

func TestTheAccountStepAdoptsAnAccountWhoseOnlyKeyFileIsTheLiveGenerationsAndRefusesAKeyInTheDefaultFile(t *testing.T) {
	const storeDir = "/etc/tilism-access"
	const live = storeDir + "/current/keys/%u"
	for _, row := range []struct {
		name      string
		patterns  string
		home      fstest.MapFS
		wantOwnIn bool
	}{
		{"the live generation's key file alone", live, nil, false},
		{"the live generation's key file and a default file with a key", live + " .ssh/authorized_keys",
			fstest.MapFS{"home/build/.ssh/authorized_keys": {Data: []byte("ssh-ed25519 AAAA\n")}}, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := &runnertest.Fake{Have: map[string]bool{"useradd": true, "id": true}}
			f.Script = func(c runner.Cmd) ([]byte, error) {
				switch c.Name {
				case "getent":
					return []byte("build:x:1001:1001::/home/build:/bin/bash\n"), nil
				case "id":
					return []byte("build\n"), nil
				case "sshd":
					return []byte("authorizedkeysfile " + row.patterns + "\n"), nil
				}
				return nil, nil
			}
			tools := runner.NewTools(f)
			v := linux.OS(tools.Have).Variants[0]
			prof, err := platform.DecodeProfile(v.Profile)
			if err != nil {
				t.Fatal(err)
			}
			gens, err := generation.New(storeDir)
			if err != nil {
				t.Fatal(err)
			}
			env := accountsEnv(Parts{Tools: tools, Platform: v.New(prof, fstest.MapFS{}, fstest.MapFS{})}, gens)
			host := fstest.MapFS{
				"etc/nsswitch.conf":                    {Data: []byte("passwd: files\n")},
				"etc/shadow":                           {Data: []byte("build:*:20411:0:99999:7:::\n")},
				"etc/ssh/sshd_config":                  {Data: []byte("AuthorizedKeysFile " + row.patterns + "\n")},
				"etc/tilism-access/current/keys/build": {Data: []byte("cert-authority,principals=\"build\" ssh-ed25519 AAAA routine\n")},
			}
			maps.Copy(host, row.home)
			env.Runner, env.Host = f, host
			want := accounts.Want{Family: rootgroups.Linux, Accounts: map[string]accounts.Access{"build": {}}}
			res, err := env.Apply(t.Context(), want, accounts.Record{Created: []string{"build"}}, nil)
			refusedOwn := errors.Is(errors.Join(res.Refused...), accounts.ErrOwnLogin)
			if err != nil || refusedOwn != row.wantOwnIn || (!row.wantOwnIn && len(res.Refused) != 0) {
				t.Errorf("Apply = %v, refused %v; want ErrOwnLogin among the refusals: %v, and no refusal when it is false", err, res.Refused, row.wantOwnIn)
			}
		})
	}
}

func TestMakePrivsepDirMakesAMissingDirectoryAndLeavesAnExistingOneAlone(t *testing.T) {
	for _, row := range []struct {
		name     string
		existing os.FileMode
		want     os.FileMode
	}{
		{"a host with no directory", 0, 0o755},
		{"a directory that the host has", 0o700, 0o700},
	} {
		t.Run(row.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "sshd")
			if row.existing != 0 {
				if err := os.Mkdir(dir, row.existing); err != nil {
					t.Fatal(err)
				}
			}
			old := syscall.Umask(0o022)
			t.Cleanup(func() { syscall.Umask(old) })
			err := makePrivsepDir(&runnertest.Fake{}, dir)
			fi, serr := os.Stat(dir)
			if err != nil || serr != nil || !fi.IsDir() || fi.Mode().Perm() != row.want {
				t.Errorf("makePrivsepDir = %v, and the directory is %v (%v); want a directory of mode %04o and no error", err, fi, serr, row.want)
			}
		})
	}
}

func TestProbeMakesTheProbeAccountBeforeSshdStartsAndRefusesOneThatTilismDidNotMake(t *testing.T) {
	for _, row := range []struct {
		name      string
		passwd    string
		wantMade  bool
		wantStart bool
		wantKept  []string
	}{
		{"a host with no probe account", "", true, true, []string{"deploy", "tlmaccess-probe"}},
		{"an account of that name that Tilism Access did not make", "tlmaccess-probe:x:998:998::/nonexistent:/usr/sbin/nologin", false, false, []string{"deploy"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			host, f := probeHost(t, row.passwd)
			store := t.TempDir()
			if err := os.Chmod(store, 0o755); err != nil { //nolint:gosec // G302: the fixture must be traversable
				t.Fatal(err)
			}
			st := probeStore(t, f)
			err := probe(t.Context(), host, st, accountBound, f, store, store+"/current/revoked.krl", "/etc/ssh/sshd_config")
			log := f.Log()
			made := strings.Contains(log, `"useradd"`)
			started := strings.Contains(log, `start "sshd"`)
			rec, rerr := st.Accounts(t.Context())
			if !errors.Is(err, loginprobe.ErrInconclusive) || made != row.wantMade || started != row.wantStart || rerr != nil || !slices.Equal(rec.Created, row.wantKept) ||
				(made && started && strings.Index(log, `"useradd"`) > strings.Index(log, `start "sshd"`)) {
				t.Errorf("probe = %v; useradd ran %v, sshd started %v, record %v (%v); want an inconclusive probe, made %v, started %v, record %v; log:\n%s",
					err, made, started, rec.Created, rerr, row.wantMade, row.wantStart, row.wantKept, log)
			}
		})
	}
}
