//go:build unix

package cmd

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
func NewEnrolJudge(p Parts) (func(ctx context.Context, sudoUser string) (EnrolFacts, error), error) {
	gens, err := generation.New(p.StoreDir)
	if err != nil {
		return nil, err
	}
	prof, files := p.Platform.Profile(), regfile.FS("/")
	sshd := lockout.Checker{Run: p.Run, Config: sshdconf.Reader{FS: files, Main: prof.SSHDConfig, DropIn: prof.DropIn}}
	host := accountsEnv(p, gens)
	db := nss.Reader{Runner: p.Run, Host: files}
	j := enrolJudge{
		keyLogin: func(ctx context.Context, name string) ([]string, error) {
			return sshd.KeyLoginRefusal(ctx, prof.SSHDConfig, name, name == names.TilismRootAccount)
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
	keyLogin    func(ctx context.Context, name string) ([]string, error)
	rootAccount func(ctx context.Context, name string) error
	passwd      func(name string) (entry string, found bool, err error)
	getent      func(ctx context.Context, name string) (entry string, found bool, err error)
	regularUIDs func() (first, last int, err error)
	shell       func(shell string) string
	krlListing  func(ctx context.Context) error
}

// judge returns an error and never an answer for a question that the host cannot answer, so that the enrol prints nothing
// that it did not judge.
func (j enrolJudge) judge(ctx context.Context, sudoUser string) (EnrolFacts, error) {
	var f EnrolFacts
	var err error
	if f.RootLogin, f.RootLoginWhy, err = j.rootLogin(ctx); err != nil {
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

// rootLogin is direct when sshd lets root in by key, account when tlmaccess-root passes and apply would make or adopt
// it, and blocked otherwise. sshd is judged for every connection at once, because the owner may later log in from any
// address and a wrong direct would leave no way to root.
func (j enrolJudge) rootLogin(ctx context.Context) (hostanchor.RootLogin, string, error) {
	rootWhy, err := j.keyLogin(ctx, names.RootAccount)
	switch {
	case errors.Is(err, lockout.ErrNoAccount):
		return hostanchor.RootBlocked, noRootAccount, nil
	case err != nil:
		return "", "", err
	case len(rootWhy) == 0:
		return hostanchor.RootDirect, "", nil
	}
	why, err := j.keyLogin(ctx, names.TilismRootAccount)
	if err != nil {
		return "", "", err
	}
	if len(why) == 0 {
		if refused := j.rootAccount(ctx, names.TilismRootAccount); refused != nil {
			why = []string{"Tilism Access can't make it its root account: " + refused.Error()}
		}
	}
	if len(why) == 0 {
		return hostanchor.RootAccount, "", nil
	}
	return hostanchor.RootBlocked, names.Plain(blockedWhy(rootWhy, why), hostanchor.MaxRootLoginWhy), nil
}

// blockedWhy names a reason that root and tlmaccess-root share once, so that tlmaccess-root's own reasons, which the
// owner acts on, are not cut from the end by the cap.
func blockedWhy(rootWhy, tilismWhy []string) string {
	shared := slices.DeleteFunc(slices.Clone(rootWhy), func(r string) bool { return !slices.Contains(tilismWhy, r) })
	own := func(why []string) string {
		return strings.Join(slices.DeleteFunc(slices.Clone(why), func(r string) bool { return slices.Contains(shared, r) }), "; ")
	}
	var parts []string
	if len(shared) > 0 {
		parts = append(parts, "neither root nor "+names.TilismRootAccount+" can log in with a key, since "+strings.Join(shared, "; "))
	}
	if r := own(rootWhy); r != "" && len(shared) > 0 {
		parts = append(parts, "root can't, since "+r)
	} else if r != "" {
		parts = append(parts, "root can't log in with a key, since "+r)
	}
	if t := own(tilismWhy); t != "" {
		parts = append(parts, names.TilismRootAccount+" can't, since "+t)
	}
	return strings.Join(parts, ", and ")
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
