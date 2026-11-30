package apply

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/citier"
	"github.com/tilism-labs/tilism-access/internal/host/accounts"
	"github.com/tilism-labs/tilism-access/internal/host/platform"
	"github.com/tilism-labs/tilism-access/internal/host/platform/linux"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/render"
	"github.com/tilism-labs/tilism-access/internal/host/rootreach"
	"github.com/tilism-labs/tilism-access/internal/host/runner"
	"github.com/tilism-labs/tilism-access/internal/rootgroups"
)

const (
	rootGroup     = "tlmroot"
	rootRule      = "/etc/sudoers.d/" + rootGroup
	unreadSudoers = "sudoers cannot be read"
	sudoRule      = "it has the sudo rule"
)

// hostTools runs useradd, usermod, getent, id and sudo for real, but not sshd, whose -T needs host keys and a privilege
// separation directory that the container does not have.
type hostTools struct{ *runner.Host }

func (h hostTools) Output(c runner.Cmd) ([]byte, error) {
	if c.Name == "sshd" {
		return []byte("authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n"), nil
	}
	return h.Host.Output(c)
}

type realHost struct {
	accounts accounts.Env
	scan     rootreach.Env
}

func (r *rig) useRealHost() {
	r.t.Helper()
	run := hostTools{runner.New()}
	tools := runner.NewTools(run)
	variant := linux.OS(tools.Have).Variants[0]
	prof, err := platform.DecodeProfile(variant.Profile)
	must(r.t, err)
	prof.SSHDConfig = r.sshdConfig()
	files := regfile.FS("/")
	plat := variant.New(prof, files, files)
	r.real = &realHost{
		accounts: accounts.Env{Runner: run, Host: files, Platform: plat, Tools: tools, KeysDir: r.gens().LivePath(render.KeysDir)},
		scan:     rootreach.Env{Runner: run, Root: "/", Family: rootgroups.Linux, Sources: plat.RootSources()},
	}
}

func hostRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput() //nolint:gosec // G204: names and arguments of the test
	if err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func holds(keys string, k ssh.PublicKey) bool {
	return strings.Contains(keys, base64.StdEncoding.EncodeToString(k.Marshal()))
}

const exitNoSuchName = 6

func undoOnCleanup(t *testing.T, name string, args ...string) {
	t.Helper()
	t.Cleanup(func() {
		out, err := exec.CommandContext(context.WithoutCancel(t.Context()), name, args...).CombinedOutput() //nolint:gosec // G204: names and arguments of the test
		var exit *exec.ExitError
		gone := errors.As(err, &exit) && exit.ExitCode() == exitNoSuchName
		if err != nil && !gone {
			t.Logf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
		}
	})
}

func TestRootAnAccountInAGroupThatSudoersGivesRootLosesItsRoutineAndDelegationLines(t *testing.T) {
	citier.Require(t)
	r := newRig(t)
	r.enrol()
	r.useRealHost()
	if out, err := exec.CommandContext(t.Context(), "getent", "passwd", "deploy").CombinedOutput(); err == nil {
		t.Fatalf("the host already has the account deploy (%s), which the test would remove", out)
	}
	undoOnCleanup(t, "userdel", "--remove", "deploy")
	routine := signer(t, "routine ca").PublicKey()
	delegate := signer(t, "delegate").PublicKey()

	doc := r.roleDocBy(1, "", docSpec{principals: ops, groups: []string{rootGroup}, vendor: true, delegate: signer(t, "delegate")})
	_, rep, err := r.apply(Options{}, doc)
	must(t, err)
	if keys := r.held().keys; !holds(keys, routine) || !holds(keys, delegate) || said(rep.Dangers, unreadSudoers) {
		t.Fatalf("keys of deploy %q, dangers %q; want the line of the routine CA and the line of the delegation, and no danger that sudoers cannot be read",
			keys, rep.Dangers)
	}

	hostRun(t, "groupadd", rootGroup)
	undoOnCleanup(t, "groupdel", rootGroup)
	t.Cleanup(func() {
		if err := os.Remove(rootRule); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Logf("remove %s: %v", rootRule, err)
		}
	})
	must(t, os.WriteFile(rootRule, []byte("%"+rootGroup+" ALL=(ALL) ALL\n"), 0o440)) //nolint:gosec // G306: sudo ignores a rule file that is not 0440
	must(t, os.Chmod(rootRule, 0o440))                                               //nolint:gosec // G302: a umask can clear bits of the mode that WriteFile was given, and sudo wants exactly 0440
	_, rep, err = r.apply(Options{})
	must(t, err)
	groups := strings.Fields(hostRun(t, "id", "-nG", "deploy"))
	keys := r.held().keys
	if !slices.Contains(groups, rootGroup) || holds(keys, routine) || holds(keys, delegate) || said(rep.Dangers, unreadSudoers) || !said(rep.Dangers, sudoRule) {
		t.Errorf("groups of deploy %q, keys %q, dangers %q; want deploy in %s, neither the line of the routine CA nor the line of the delegation, a danger that the account has the sudo rule, and none that sudoers cannot be read",
			groups, keys, rep.Dangers, rootGroup)
	}
}
