//go:build unix

package cmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/tilism-labs/tilism-access/internal/host/generation"
	"github.com/tilism-labs/tilism-access/internal/host/lockout"
	"github.com/tilism-labs/tilism-access/internal/host/nss"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/sshdconf"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/names"
)

// EnrolFacts are what the enrol answer says of the host besides its keys: how the owner reaches root, the account that
// ran the enrol under sudo, and whether the host's ssh-keygen lists a key revocation list.
type EnrolFacts struct {
	RootLogin    hostanchor.RootLogin
	RootLoginWhy string
	InstallUser  string
	KRLListing   bool
}

func (f EnrolFacts) in(en hostanchor.Enrolled) hostanchor.Enrolled {
	en.RootLogin, en.RootLoginWhy, en.InstallUser, en.KRLListing = f.RootLogin, f.RootLoginWhy, f.InstallUser, f.KRLListing
	return en
}

// NewEnrolJudge is [Facts.Enrol] for the host of p. Its account step sees the live generation's key files as apply's own,
// so that a host that apply made tlmaccess-root on is not refused for the key file that render wrote.
func NewEnrolJudge(p Parts) (func(ctx context.Context, sudoUser, session string) (EnrolFacts, error), error) {
	gens, err := generation.New(p.StoreDir)
	if err != nil {
		return nil, err
	}
	prof, files := p.Platform.Profile(), regfile.FS("/")
	sshd := lockout.Checker{Run: p.Run, Config: sshdconf.Reader{FS: files, Main: prof.SSHDConfig, DropIn: prof.DropIn}}
	host := accountsEnv(p, gens)
	db := nss.Reader{Runner: p.Run, Host: files}
	j := enrolJudge{
		keyLogin: func(ctx context.Context, name string, from lockout.Peer) (string, error) {
			return sshd.KeyLoginRefusal(ctx, prof.SSHDConfig, name, name == names.TilismRootAccount, from)
		},
		rootAccount: func(ctx context.Context, name string) error { return host.RootAccountRefusal(ctx, p.Family, name) },
		passwd:      db.LocalPasswd,
		getent:      func(ctx context.Context, name string) (string, bool, error) { return db.Getent(ctx, "passwd", name) },
		regularUIDs: p.Platform.RegularUIDs,
		shell:       sshd.ShellProblem,
		krlListing:  func(ctx context.Context) error { return requireKRLListing(ctx, p.Run, p.StateDir) },
	}
	return j.judge, nil
}

type enrolJudge struct {
	keyLogin    func(ctx context.Context, name string, from lockout.Peer) (string, error)
	rootAccount func(ctx context.Context, name string) error
	passwd      func(name string) (entry string, found bool, err error)
	getent      func(ctx context.Context, name string) (entry string, found bool, err error)
	regularUIDs func() (first, last int, err error)
	shell       func(shell string) string
	krlListing  func(ctx context.Context) error
}

// judge returns an error and never an answer for a question that the host cannot answer. Trusting session, which reaches
// enroll as an argument because sudo's env_reset drops SSH_CONNECTION, is no weaker than trusting SUDO_USER, since only a
// root caller reaches enroll.
func (j enrolJudge) judge(ctx context.Context, sudoUser, session string) (EnrolFacts, error) {
	var f EnrolFacts
	var err error
	if f.RootLogin, f.RootLoginWhy, err = j.rootLogin(ctx, session); err != nil {
		return EnrolFacts{}, fmt.Errorf("judge how root logs in here: %w", err)
	}
	if f.InstallUser, err = j.installUser(ctx, sudoUser); err != nil {
		return EnrolFacts{}, fmt.Errorf("judge the account that ran the enrol: %w", err)
	}
	switch err := j.krlListing(ctx); {
	case err == nil:
		f.KRLListing = true
	case !errors.Is(err, generation.ErrNoKRLListing):
		return EnrolFacts{}, err
	}
	return f, nil
}

// rootLogin is direct when sshd lets root in by key, account when tlmaccess-root passes and apply would make or adopt it,
// and blocked otherwise. A session that is absent or does not parse never makes root direct, since a wrong direct leaves
// the owner no way to root at all.
func (j enrolJudge) rootLogin(ctx context.Context, session string) (hostanchor.RootLogin, string, error) {
	from, unknown := lockout.ParseSSHConnection(session)
	rootWhy, err := j.keyLogin(ctx, names.RootAccount, from)
	switch {
	case errors.Is(err, lockout.ErrNoAccount):
		return hostanchor.RootBlocked, noRootAccount, nil
	case err != nil:
		return "", "", err
	case rootWhy == "" && unknown != nil:
		rootWhy = "its logins can't be judged from the owner's address, which the host was not given: " + unknown.Error()
	case rootWhy == "":
		return hostanchor.RootDirect, "", nil
	}
	why, err := j.keyLogin(ctx, names.TilismRootAccount, from)
	if err != nil {
		return "", "", err
	}
	if why == "" {
		if refused := j.rootAccount(ctx, names.TilismRootAccount); refused != nil {
			why = "tilism can't make it its root account: " + refused.Error()
		}
	}
	if why == "" {
		return hostanchor.RootAccount, "", nil
	}
	text := fmt.Sprintf("root can't log in with a key, since %s, and %s can't, since %s", rootWhy, names.TilismRootAccount, why)
	return hostanchor.RootBlocked, names.Plain(text, hostanchor.MaxRootLoginWhy), nil
}

// sessionFlag is the --session of the verbs that print an enrol answer: the owner's SSH_CONNECTION, which the owner's root
// script passes as an argument since sudo drops the variable.
func sessionFlag(fs *flag.FlagSet) *string {
	return fs.String("session", "", "the SSH_CONNECTION of the owner's ssh session")
}

const noRootAccount = "the host's name service has no account named root, so neither root nor " + names.TilismRootAccount + ", whose sudo runs as root, can reach it"

// installUser is sudoUser only when it is a local passwd account that the name service resolves to, with a regular uid
// and a login shell, and "" otherwise. A directory account never is, because the owner's tool gives the emergency keys to
// this account, and they must not depend on a directory answering.
func (j enrolJudge) installUser(ctx context.Context, sudoUser string) (string, error) {
	if !hostanchor.ValidInstallUser(sudoUser) {
		return "", nil
	}
	entry, found, err := j.passwd(sudoUser)
	if err != nil || !found {
		return "", err
	}
	resolved, found, err := j.getent(ctx, sudoUser)
	if err != nil || !found || resolved != entry {
		return "", err
	}
	first, last, err := j.regularUIDs()
	if err != nil {
		return "", err
	}
	uid, _, err := nss.ParsePasswd(entry, sudoUser)
	if err != nil {
		return "", err
	}
	if uid < first || uid > last || j.shell(entry[strings.LastIndexByte(entry, ':')+1:]) != "" {
		return "", nil
	}
	return sudoUser, nil
}
