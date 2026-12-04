package publish

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/gate"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/machine"
	"github.com/tilism-labs/tilism-access/internal/names"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// MethodRemover builds and sends the removal of 1 sign-in method that ListSignInMethods listed. cmd/tilism wires
// signin.BuildRemove and signin.Apply into the [Publisher], because package signin imports this one.
type MethodRemover interface {
	BuildRemove(m *ownerv1.SignInMethod, aud string, now time.Time) (readauth.MethodChange, error)
	Apply(ctx context.Context, s MethodSender, doc, sig []byte) error
}

type MethodSender interface {
	Account() keys.Account
	Call(aud, proc string, body []byte) (string, error)
}

// Ends of the drops of sign-in methods: none repeats a value of what the coordination service listed, and none holds a
// signature or a document.
var (
	// errRecoverMethodsUnlisted is a list of the sign-in methods that could not be read, which is never a list with nothing to
	// drop, because a recovery is done only once every pick is gone from it.
	errRecoverMethodsUnlisted = errors.New("the coordination service didn't list your account's sign-in methods, so no method was removed and the recovery is not finished. Run the same command again")
	// errRecoverMethodNotRemoved is a removal that [MethodRemover.Apply] didn't end with an apply, or 1 that the list still holds
	// after the service applied it. The recorded choice and removal stay, so the rerun goes on from them.
	errRecoverMethodNotRemoved = errors.New("the coordination service didn't remove a sign-in method that you chose to drop, so the recovery is not finished")
	errRecoverNoRemover        = errors.New("this Tilism Access can't remove sign-in methods, so nothing was signed and the recovery is not finished")
	// errRecoverRemovalSigner is a removal whose signature doesn't verify under the recovery key, which alone signs one.
	errRecoverRemovalSigner = errors.New("the removal of a sign-in method was not signed by this recovery's recovery key, so it was not sent and the recovery is not finished")
)

// errRecoverMethodNotListed is a --drop-method that names no method that the coordination service lists, which exits 2
// before anything is signed, because a removal is built from the listed method alone.
var errRecoverMethodNotListed = machine.Usage("a --drop-method names no sign-in method that the coordination service lists on your account, so nothing was signed. Run the command with no --drop-method to see the list")

const appRecoverWaitMethods = "sign-in-methods"

// Every attribute shown is the coordination service's word, and a removal that the recovery signs starts with no device
// of the account.
const (
	methodVerified = "The coordination service says the provider verified this."
	methodStarted  = "This recovery started this removal."
)

type methodChooser interface {
	// chooseMethods is the IDs of the methods of listed that the owner picks to drop, while the record holds no choice. A nil
	// answer keeps every method.
	chooseMethods(ctx context.Context, s keys.State, listed []*ownerv1.SignInMethod) ([]string, error)
	// holdRecorded refuses a run whose own answer names another choice than recorded, which no run changes.
	holdRecorded(recorded keys.RecordedMethods) error
}

type methodDrops struct {
	paths    localstate.Paths
	service  *svc.Service
	acct     keys.Account
	tokens   *keys.ReadKey
	recovery ssh.PublicKey
	gate     func(context.Context) (*gate.Gate, error)
	chooser  methodChooser
}

type methodSender struct {
	acct keys.Account
	*keys.ReadKey
}

func (s methodSender) Account() keys.Account { return s.acct }

// dropMethods drops the sign-in methods that the owner picks, recording the picks before anything is signed. It removes 1
// pick at a time and lists again, so the list alone decides that a pick is done, and a removed pick that the list still
// holds is [errRecoverMethodNotRemoved].
func (p Publisher) dropMethods(ctx context.Context, d methodDrops, s *keys.State) error {
	listed, err := d.list(ctx)
	if err != nil {
		return err
	}
	drop, err := p.recordChoice(ctx, d, s, listed)
	if err != nil {
		return err
	}
	removed := map[string]bool{}
	for {
		m := firstPicked(listed, drop)
		switch {
		case m == nil:
			return nil
		case removed[m.GetId()]:
			return fmt.Errorf("%w: the coordination service still lists the %s it took the removal of", errRecoverMethodNotRemoved, methodName(m))
		}
		if err := p.removeMethod(ctx, d, s, m); err != nil {
			return err
		}
		removed[m.GetId()] = true
		if listed, err = d.list(ctx); err != nil {
			return err
		}
	}
}

// recordChoice is step 2 of the drops: while the record of s holds no choice, it records the chooser's picks among
// listed, and otherwise the run's own answer is held to the recorded choice.
func (p Publisher) recordChoice(ctx context.Context, d methodDrops, s *keys.State, listed []*ownerv1.SignInMethod) ([]string, error) {
	if recorded := s.RecordedMethods(); recorded != nil {
		return recorded.Drop, d.chooser.holdRecorded(*recorded)
	}
	picks, err := d.chooser.chooseMethods(ctx, *s, listed)
	if err != nil {
		return nil, err
	}
	if err := s.RecordMethods(picks); err != nil {
		return nil, err
	}
	return picks, keys.Saved(p.Admin.Err, keys.Save(d.paths.Owner, *s))
}

// list is the account's sign-in methods as the coordination service lists them. A read that fails is
// [errRecoverMethodsUnlisted].
func (d methodDrops) list(ctx context.Context) ([]*ownerv1.SignInMethod, error) {
	resp, err := coordinator.ListSignInMethods(ctx, d.service, d.acct.Tenant, d.tokens.Read)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRecoverMethodsUnlisted, err)
	}
	return resp.GetMethods(), nil
}

func firstPicked(listed []*ownerv1.SignInMethod, drop []string) *ownerv1.SignInMethod {
	for _, m := range listed {
		if slices.Contains(drop, m.GetId()) {
			return m
		}
	}
	return nil
}

// removeMethod sends the removal that the record keeps for m while its `exp` is ahead, or a new one
// ([Publisher.signRemoval]), by [MethodRemover.Apply], taking its verdict as given. A removal that didn't apply is
// [errRecoverMethodNotRemoved] with the method named, and the record keeps it.
func (p Publisher) removeMethod(ctx context.Context, d methodDrops, s *keys.State, m *ownerv1.SignInMethod) error {
	if p.Methods == nil {
		return errRecoverNoRemover
	}
	r, err := p.signedRemoval(ctx, d, s, m)
	if err != nil {
		return err
	}
	if err := p.Methods.Apply(ctx, methodSender{acct: d.acct, ReadKey: d.tokens}, r.Doc, r.Sig); err != nil {
		return fmt.Errorf("%w: the %s: %w", errRecoverMethodNotRemoved, methodName(m), err)
	}
	return nil
}

// signedRemoval is the removal of m that the record of s keeps while its `exp` is ahead of this device's clock, sent again as
// it is so that no change ID is signed twice. Any other is replaced by a new removal that the recovery key signs and the
// record keeps before it is sent.
func (p Publisher) signedRemoval(ctx context.Context, d methodDrops, s *keys.State, m *ownerv1.SignInMethod) (keys.RecordedRemoval, error) {
	now := p.Admin.Now()
	if held := s.RecordedMethods(); held != nil && held.Removal != nil && held.Removal.Method == m.GetId() {
		r := held.Removal
		if c, err := readauth.ParseMethodChange(r.Doc); err == nil && now.Unix() < c.Exp {
			return *r, nil
		}
	}
	aud, err := readauth.Audience(d.acct.Tenant, d.service)
	if err != nil {
		return keys.RecordedRemoval{}, err
	}
	c, err := p.Methods.BuildRemove(m, aud, now)
	if err != nil {
		return keys.RecordedRemoval{}, err
	}
	g, err := d.gate(ctx)
	if err != nil {
		return keys.RecordedRemoval{}, err
	}
	doc, sig, err := signRemoval(g, d.recovery, c)
	if err != nil {
		return keys.RecordedRemoval{}, err
	}
	r := keys.RecordedRemoval{Method: m.GetId(), Doc: doc, Sig: sig}
	if err := s.RecordRemoval(r); err != nil {
		return keys.RecordedRemoval{}, err
	}
	return r, keys.Saved(p.Admin.Err, keys.Save(d.paths.Owner, *s))
}

// signRemoval signs c's document by the signer behind g and verifies it under recovery, the recovery key, before it is
// returned, so a signature of any other key is [errRecoverRemovalSigner] and is never kept or sent.
func signRemoval(g *gate.Gate, recovery ssh.PublicKey, c readauth.MethodChange) (doc, sig []byte, err error) {
	if doc, err = c.Encode(); err != nil {
		return nil, nil, err
	}
	if err := g.Register(readauth.SignInMethodNamespace, doc); err != nil {
		return nil, nil, err
	}
	if sig, err = sshsig.Sign(g, readauth.SignInMethodNamespace, doc); err != nil {
		return nil, nil, err
	}
	if _, err := sshsig.Verify([]ssh.PublicKey{recovery}, readauth.SignInMethodNamespace, doc, sig); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errRecoverRemovalSigner, err)
	}
	return doc, sig, nil
}

func methodName(m *ownerv1.SignInMethod) string {
	return "sign-in method " + m.GetId() + " (" + m.GetKind() + ")"
}

type recoverAppMethod struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Email        string `json:"email"`
	Login        string `json:"login"`
	PasskeyLabel string `json:"passkey_label"`
	Subject      string `json:"subject"`
	Credential   string `json:"credential"`
	KeyHash      string `json:"key_hash"`
	Dropped      bool   `json:"dropped"`
}

func methodDocsOf(listed []*ownerv1.SignInMethod, drop []string) []recoverAppMethod {
	out := make([]recoverAppMethod, 0, len(listed))
	for _, m := range listed {
		out = append(out, recoverAppMethod{
			ID: m.GetId(), Kind: m.GetKind(), Email: m.GetEmail(), Login: m.GetLogin(), PasskeyLabel: m.GetPasskeyLabel(),
			Subject: m.GetSubject(), Credential: m.GetCredential(), KeyHash: m.GetKeyHash(), Dropped: slices.Contains(drop, m.GetId()),
		})
	}
	return out
}

// methodsHash is `confirm_methods`: `sha256:` and the lower-case hex SHA-256 of the JSON of the dropped methods of shown, in
// their order. A picked method changed in any attribute has another hash, so a --confirm-methods agrees only to the methods
// that the owner saw.
func methodsHash(shown []recoverAppMethod) (string, error) {
	picked := slices.DeleteFunc(slices.Clone(shown), func(m recoverAppMethod) bool { return !m.Dropped })
	b, err := json.Marshal(picked)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// chooseMethods is the app's answer from the run's flags. The picks are taken only when --confirm-methods is the hash of the
// picked methods as the list gives them now ([methodsHash]), and otherwise the run ends at the wait again with that hash,
// signing nothing.
func (f appFront) chooseMethods(_ context.Context, s keys.State, listed []*ownerv1.SignInMethod) ([]string, error) {
	drop := f.answer.DropMethods
	switch {
	case f.answer.KeepMethods:
		return nil, nil
	case len(drop) == 0 && len(listed) == 0:
		return nil, nil
	case len(drop) == 0:
		return nil, f.waitForMethods(s, methodDocsOf(listed, nil), nil)
	}
	for _, id := range drop {
		if !slices.ContainsFunc(listed, func(m *ownerv1.SignInMethod) bool { return m.GetId() == id }) {
			return nil, errRecoverMethodNotListed
		}
	}
	shown := methodDocsOf(listed, drop)
	hash, err := methodsHash(shown)
	if err != nil {
		return nil, err
	}
	if f.answer.ConfirmMethods != hash {
		return nil, f.waitForMethods(s, shown, &hash)
	}
	return drop, nil
}

// holdRecorded refuses, before anything is signed, a run whose --drop-method or --keep-methods names another set of
// methods than the recorded choice, because some of its removals may have been applied and a new choice can't undo them.
func (f appFront) holdRecorded(recorded keys.RecordedMethods) error {
	if !f.answer.KeepMethods && len(f.answer.DropMethods) == 0 {
		return nil
	}
	if slices.Equal(slices.Sorted(slices.Values(f.answer.DropMethods)), slices.Sorted(slices.Values(recorded.Drop))) {
		return nil
	}
	chose := "to keep every sign-in method"
	if len(recorded.Drop) > 0 {
		chose = "to drop the sign-in methods " + strings.Join(recorded.Drop, ", ")
	}
	return machine.Usage("a --drop-method or --keep-methods names other sign-in methods than an earlier run of this recovery chose, and a recorded choice is not changed, because some of its removals may have been applied, so nothing was signed. That run chose " + chose + ". Run the command again with its flags, or with neither flag")
}

func (f appFront) waitForMethods(s keys.State, shown []recoverAppMethod, hash *string) error {
	wait := appRecoverDocOf(f.app, f.acct, s)
	wait.Methods, wait.ConfirmMethods, wait.WaitingFor = shown, hash, []string{appRecoverWaitMethods}
	if err := writeRecoverAppDoc(f.out, wait); err != nil {
		return err
	}
	return machine.ErrSetupWaiting
}

func (p Publisher) appMethodDrops(run appRecoverRun, s keys.State, chooser methodChooser) (methodDrops, error) {
	service, err := s.Service()
	if err != nil {
		return methodDrops{}, err
	}
	return methodDrops{
		paths: run.paths, service: service, acct: run.acct, tokens: run.tokens, recovery: run.backup, chooser: chooser,
		gate: func(ctx context.Context) (*gate.Gate, error) { return p.Admin.AppRecoveryGate(ctx, run.key) },
	}, nil
}

// terminalMethods is the terminal's chooser: it asks of each listed method whether to drop it, with no as the default,
// because a recovery after a lost device is not always a theft.
type terminalMethods struct {
	a  keys.Admin
	in *bufio.Reader
}

func (t terminalMethods) chooseMethods(_ context.Context, _ keys.State, listed []*ownerv1.SignInMethod) ([]string, error) {
	if len(listed) == 0 {
		return nil, nil
	}
	say(t.a.Err, "The coordination service lists %d sign-in methods on your account. What it shows of each is its word, and each method that you drop is removed with your recovery key, which ends its sessions.\n", len(listed))
	var drop []string
	for _, m := range listed {
		say(t.a.Err, "%s", methodScreen(m))
		yes, err := t.a.Confirm(t.in, "Drop this sign-in method?")
		if err != nil {
			return nil, err
		}
		if yes {
			drop = append(drop, m.GetId())
		}
	}
	return drop, nil
}

func (terminalMethods) holdRecorded(keys.RecordedMethods) error { return nil }

func methodScreen(m *ownerv1.SignInMethod) string {
	var b strings.Builder
	b.WriteString("  Sign-in method: " + methodKindName(m.GetKind()) + "\n")
	for _, a := range []struct{ name, value string }{
		{"Subject", m.GetSubject()}, {"Credential ID", m.GetCredential()}, {"Key hash", m.GetKeyHash()}, {"Email", m.GetEmail()},
		{"GitHub login", m.GetLogin()}, {"Passkey label", m.GetPasskeyLabel()},
	} {
		if a.value != "" {
			b.WriteString("    " + a.name + ": " + a.value + "\n")
		}
	}
	b.WriteString("    " + methodVerified + "\n    " + methodStarted + "\n")
	return b.String()
}

func methodKindName(kind string) string {
	switch kind {
	case names.MethodApple:
		return "Apple"
	case names.MethodGitHub:
		return "GitHub"
	case names.MethodGoogle:
		return "Google"
	case names.MethodPasskey:
		return "passkey"
	}
	return kind
}

// terminalDropMethods drops sign-in methods after the recovery's publish put this device's read key in the head, whose tokens
// read the methods and carry the removals. The recovery key is asked for once for each removal.
func (p Publisher) terminalDropMethods(ctx context.Context, paths localstate.Paths, s *keys.State, recoveryKey keys.Key) error {
	acct, err := keys.AccountOf(s.Tenant, s.CoordinatorURL, s.CoordinatorPin)
	if err != nil {
		return err
	}
	service, err := s.Service()
	if err != nil {
		return err
	}
	recovery, err := names.KeyLine(recoveryKey.Pub)
	if err != nil {
		return err
	}
	tokens, err := p.Admin.OpenReadKey(ctx, paths.Owner, *s)
	if err != nil {
		return err
	}
	opened := *s
	d := methodDrops{
		paths: paths, service: service, acct: acct, tokens: tokens, recovery: recovery,
		chooser: terminalMethods{a: p.Admin, in: bufio.NewReader(p.Admin.In)},
		gate:    func(ctx context.Context) (*gate.Gate, error) { return p.Admin.SigningGate(ctx, opened) },
	}
	return p.dropMethods(ctx, d, s)
}
