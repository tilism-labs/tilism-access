//go:build unix

package cmd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/host/regfile"
	"github.com/tilism-labs/tilism-access/internal/host/rootowned"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/state"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

var (
	errEnrolled      = errors.New("this server is enrolled already; tilism host add passes --again to enrol it again")
	errOtherServer   = errors.New("the anchor names another tenant or server than this server enrolled with, and an enrolment is replaced only for the same ones")
	errAppliedAnchor = errors.New("this server has applied a grants document, so a new anchor would not take effect; " +
		"re-enrolling a server that has applied a document needs the recovery path, which is not built yet")
	// errRolledBack refuses enrolling a host rolled back after a document applied or was staged: a new anchor would not
	// take effect over its applied state, and the next run would record a staged first document under an enrolment that
	// never verified it.
	errRolledBack = errors.New("this server was rolled back after a grants document applied or was staged, and enrolling it again needs the recovery path (#339), which is not built yet")
	errNoHostKey  = errors.New("sshd has no ed25519 host key here, and Tilism Access pins this server by it; make one with ssh-keygen -A")
)

const maxHostPub = 16 << 10

// enroll checks everything that can refuse before it writes anything. A tenant change first drops what was written for the old tenant, then makes sync.json, the report key and the delegate key, and
// writes the enrolment last as the commit point. On a rolled-back host the rollback mark is removed last, so that a crash leaves it rolled back.
func enroll(ctx context.Context, e Env, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	again := fs.Bool("again", false, "replace the enrolment that this server has")
	if err := flags(fs, args); err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(e.Stdin, hostanchor.MaxSize+1))
	if err != nil {
		return fmt.Errorf("read the anchor: %w", err)
	}
	a, err := hostanchor.Decode(raw)
	if err != nil {
		return err
	}
	en, cfg := state.EnrolmentOf(a), syncConfigOf(a)
	if _, err := cfg.Encode(); err != nil {
		return err
	}
	facts, err := e.Facts()
	if err != nil {
		return err
	}
	hostPub, err := sshdHostKey(facts.HostPub)
	if err != nil {
		return err
	}
	judged, err := facts.Enrol(ctx, e.SudoUser)
	if err != nil {
		return err
	}
	h, err := openHost(ctx, e)
	if err != nil {
		return err
	}
	defer h.close()
	unlock, err := h.store.Lock(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	rolledBack, err := h.mayEnrol(ctx, en, *again)
	if err != nil {
		return err
	}
	freshCA, err := h.holdsNoEnrolment(ctx, rolledBack)
	if err != nil {
		return err
	}
	if err := h.forgetOtherTenant(ctx, a.Tenant); err != nil {
		return err
	}
	if err := h.spool.WriteSyncConfig(cfg); err != nil {
		return err
	}
	key, err := reportKey(e.Paths.Etc, e.Run)
	if err != nil {
		return err
	}
	delegatePub, issuer, err := h.delegateKey(ctx)
	if err != nil {
		return err
	}
	caPair, err := h.enrolCAPair(ctx, freshCA)
	if err != nil {
		return err
	}
	if err := h.store.SetEnrolment(ctx, en); err != nil {
		return err
	}
	if rolledBack {
		if err := h.store.EndRollBack(ctx); err != nil {
			return fmt.Errorf("the server is enrolled and still rolled back, so it applies nothing until enroll runs again: %w", err)
		}
	}
	switch err := h.report(ctx, key, e.Clock()); {
	case errors.Is(err, spool.ErrNoFetcherKey):
		note(e, "the first applied report waits for tlmaccess-syncd to make its key; sudo tlmaccess-apply pull writes it")
	case errors.Is(err, errNoReissue):
	case err != nil:
		return fmt.Errorf("the server is enrolled, and its first applied report was not written: %w", err)
	}
	return answerEnrolled(e, judged, hostanchor.Enrolled{HostPub: hostPub, ReportPub: key.PublicKey(), DelegatePub: delegatePub,
		CA: caPair, EKIssuer: issuer})
}

func answerEnrolled(e Env, judged EnrolFacts, en hostanchor.Enrolled) error {
	b, err := hostanchor.EncodeEnrolled(judged.in(en))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(e.Stdout, "%s\n", b)
	return err
}

func syncConfigOf(a hostanchor.Anchor) spool.SyncConfig {
	return spool.SyncConfig{CoordinatorCA: a.CoordinatorCA, CoordinatorPin: a.Coordinator.Pin().String(),
		CoordinatorURL: a.Coordinator.URL(), Server: a.Server, Tenant: a.Tenant}
}

// mayEnrol refuses en on an enrolled host without again, with another tenant or server than the enrolment, and on a host
// that has applied a document, for anything but its enrolment. Only a first document is verified against the enrolment,
// so a new anchor on an applied host would change nothing while enroll said it had.
func (h *host) mayEnrol(ctx context.Context, en verify.Enrolment, again bool) (rolledBack bool, err error) {
	if rolledBack, err = h.enrolsAfresh(ctx); err != nil || rolledBack {
		return rolledBack, err
	}
	return false, h.mayReplace(ctx, en, again)
}

// enrolsAfresh is whether the host is rolled back; such a host enrols afresh only when it has applied and staged nothing,
// and is errRolledBack otherwise. A staged document counts as applied, since the next run's settle would record it under
// the new enrolment unverified by it.
func (h *host) enrolsAfresh(ctx context.Context) (rolledBack bool, err error) {
	if rolledBack, err = h.store.RolledBack(ctx); err != nil || !rolledBack {
		return false, err
	}
	switch held, err := h.store.AppliedOrStaged(ctx); {
	case err != nil:
		return true, err
	case held:
		return true, errRolledBack
	}
	return true, nil
}

func (h *host) mayReplace(ctx context.Context, en verify.Enrolment, again bool) error {
	old, err := h.store.Enrolment(ctx)
	enrolled := err == nil
	switch {
	case errors.Is(err, state.ErrNotEnrolled):
	case err != nil:
		return err
	case !again:
		return errEnrolled
	case old.Tenant != en.Tenant || old.Server != en.Server:
		return errOtherServer
	}
	_, applied, err := h.store.Applied(ctx)
	if err != nil || !applied {
		return err
	}
	if enrolled {
		if same, err := sameEnrolment(old, en); err != nil || same {
			return err
		}
	}
	return errAppliedAnchor
}

func sameEnrolment(a, b verify.Enrolment) (bool, error) {
	x, err := verify.EncodeEnrolment(a)
	if err != nil {
		return false, err
	}
	y, err := verify.EncodeEnrolment(b)
	return bytes.Equal(x, y), err
}

// forgetOtherTenant forgets the outbox, policy anchor and delegate keys held for the tenant that etc/sync.json names when that is
// not tenant, or the file names none or does not read. policy.json goes first, so that sync stops asking for the old chain before
// the record is gone. The delegate keys go last, so that a forget that fails leaves them and the next enrol forgets again.
func (h *host) forgetOtherTenant(ctx context.Context, tenant string) error {
	if !h.otherTenant(ctx, tenant) {
		return nil
	}
	n, err := h.spool.ForgetPosted()
	if n > 0 {
		note(h.e, "removed %d login and claim reports and record copies of the tenant that sync.json named, which sync may not all have posted", n)
	}
	if err != nil {
		return err
	}
	if err := h.spool.DropPolicyInbox(); err != nil {
		return err
	}
	if err := h.store.DropFollower(ctx); err != nil {
		return err
	}
	if err := h.store.DropPolicyMarker(ctx); err != nil {
		return err
	}
	if err := h.store.DropSigned(ctx); err != nil {
		return err
	}
	if err := h.store.DropSyncMarks(ctx); err != nil {
		return err
	}
	if err := h.store.DropLoginState(ctx); err != nil {
		return err
	}
	return h.store.DropDelegateKeys(ctx)
}

// otherTenant is whether what the host holds may be another tenant's than tenant: neither its enrolment nor etc/sync.json
// names tenant, which includes a file that does not read.
func (h *host) otherTenant(ctx context.Context, tenant string) bool {
	if en, err := h.store.Enrolment(ctx); err == nil && en.Tenant == tenant {
		return false
	}
	old, err := h.spool.ReadSyncConfig()
	return err != nil || old.Tenant != tenant
}

func (h *host) holdsNoEnrolment(ctx context.Context, rolledBack bool) (bool, error) {
	if rolledBack {
		return true, nil
	}
	_, err := h.store.Enrolment(ctx)
	if errors.Is(err, state.ErrNotEnrolled) {
		return true, nil
	}
	return false, err
}

// enrolCAPair is a fresh pair when fresh, which deletes any pair the host held so that a pair that 1 code or account was
// offered never reaches another, and otherwise the pair the host holds. A keygen that fails answers with no pair, since a
// server enrols without a CA.
func (h *host) enrolCAPair(ctx context.Context, fresh bool) (hostreport.CAKeys, error) {
	ensure := func(ctx context.Context) (state.CAKeys, error) { return h.ensureCAPair(ctx, true) }
	if fresh {
		ensure = h.freshCAPair
	}
	rec, err := ensure(ctx)
	return rec.Pair, err
}

// sshdHostKey is sshd's ed25519 host public key from path, the profile's, which only root may be able to replace. A host
// without one is errNoHostKey.
func sshdHostKey(path string) (ssh.PublicKey, error) {
	if why := rootowned.Problem(path); why != "" {
		return nil, fmt.Errorf("sshd's host key %s: %s", canon.Quote([]byte(path)), why)
	}
	f, err := regfile.FS(filepath.Dir(path)).Open(filepath.Base(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errNoHostKey
	}
	if err != nil {
		return nil, fmt.Errorf("sshd's host key: %w", err)
	}
	b, err := regfile.Read(f, path, maxHostPub)
	if err != nil {
		return nil, fmt.Errorf("sshd's host key: %w", err)
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey(b)
	switch {
	case err != nil:
		return nil, fmt.Errorf("sshd's host key %s does not parse: %w", canon.Quote([]byte(path)), err)
	case !names.HostKey.Allows(k):
		return nil, fmt.Errorf("%w (%s holds a %s key)", errNoHostKey, canon.Quote([]byte(path)), k.Type())
	}
	return k, nil
}
