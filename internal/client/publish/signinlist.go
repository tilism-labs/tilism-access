package publish

import (
	"context"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const (
	// MethodSigned is a method whose add an admin key of the verified head signed for this account.
	MethodSigned = "signed"
	// MethodSignUp is the 1 method with no signed add that the coordination service says came with the account's sign-up.
	MethodSignUp = "sign_up"
	// MethodBeforeListed is a method with no signed add among the listed changes, which may have dropped off a full list.
	MethodBeforeListed = "before_listed"
	// MethodUnsigned is any other method with no signed add.
	MethodUnsigned = "unsigned"
)

// maxListedChanges is the most changes that ListMethodChanges lists. A list that holds this many may have left older
// ones out.
const maxListedChanges = 100

// SignInList is the account's sign-in methods as status judges them: when Listed is false the service didn't list them
// and nothing else is set. Warning is that a method that no signature added is on the account, beside the 1 that may have
// come with the sign-up.
type SignInList struct {
	Listed      bool
	ProvidersOn bool
	Methods     []SignInMethod
	Warning     bool
}

// SignInMethod is 1 listed method, under the names of owner.proto's SignInMethod, with the label and fingerprint of the
// admin key whose signed add counts for it ("" for none).
type SignInMethod struct {
	ID           string
	Kind         string
	Email        string
	Login        string
	PasskeyLabel string
	Status       string
	SignedBy     string
	SignedByKey  string
	AddedAt      time.Time
}

// signInListOf reads tenant's methods and applied changes at s and judges them against head, the verified head. A read
// that fails gives a list that is not Listed, which decides nothing else.
func signInListOf(ctx context.Context, s *svc.Service, tenant string, read coordinator.Signer, head policydoc.Doc) *SignInList {
	aud, err := readauth.Audience(tenant, s)
	if err != nil {
		return &SignInList{}
	}
	methods, err := coordinator.ListSignInMethods(ctx, s, tenant, read)
	if err != nil {
		return &SignInList{}
	}
	changes, err := coordinator.ListMethodChanges(ctx, s, tenant, read)
	if err != nil {
		return &SignInList{}
	}
	l := signInList(head, aud, methods.GetMethods(), changes)
	l.ProvidersOn = methods.GetProvidersOn()
	return &l
}

// signInList counts a listed change as the signed add of a method only when its signature verifies in [readauth.SignInMethodNamespace] under the admin keys of head, its aud and
// method match, and no signed remove of the method is newer. A signature under a key that head doesn't hold proves nothing, because a hostile coordination service can sign with
// any key it holds.
func signInList(head policydoc.Doc, aud string, methods []*ownerv1.SignInMethod, changes []*ownerv1.AppliedMethodChange) SignInList {
	adds := signedAdds(head, aud, changes)
	full, oldest := len(changes) >= maxListedChanges, oldestApplied(changes)
	l := SignInList{Listed: true, Methods: make([]SignInMethod, 0, len(methods))}
	signUp := false
	for _, m := range methods {
		item := SignInMethod{ID: m.GetId(), Kind: m.GetKind(), Email: m.GetEmail(), Login: m.GetLogin(), PasskeyLabel: m.GetPasskeyLabel(), AddedAt: unixTime(m.GetAddedAt())}
		key, ok := adds[methodIdentity(m.GetKind(), m.GetSubject(), m.GetKeyHash())]
		switch {
		case ok:
			item.Status, item.SignedByKey = MethodSigned, ssh.FingerprintSHA256(key)
			item.SignedBy = ownerchange.LabelOf(head, item.SignedByKey)
		case m.AddedFrom == nil && !signUp:
			item.Status, signUp = MethodSignUp, true
		case full && m.GetAddedAt() <= oldest:
			item.Status = MethodBeforeListed
		default:
			item.Status, l.Warning = MethodUnsigned, true
		}
		l.Methods = append(l.Methods, item)
	}
	return l
}

// signedAdds are the keys that signed the adds of changes that count as signed, by method identity. The newest signed
// change of a method decides, so a method whose newest signed change is a remove has no signed add, and a service that
// lists it again is judged as one that no signature added.
func signedAdds(head policydoc.Doc, aud string, changes []*ownerv1.AppliedMethodChange) map[string]ssh.PublicKey {
	keys := policydoc.NamespaceKeys(head)
	adds := map[string]ssh.PublicKey{}
	decided := map[string]bool{}
	for _, applied := range changes {
		doc, sig := applied.GetChange().GetPayload(), applied.GetChange().GetSig()
		c, err := readauth.ParseMethodChange(doc)
		if err != nil || c.Aud != aud || (c.Op != readauth.OpAdd && c.Op != readauth.OpRemove) {
			continue
		}
		key, err := sshsig.Verify(keys, readauth.SignInMethodNamespace, doc, sig)
		if err != nil {
			continue
		}
		id := methodIdentity(c.Provider, c.Subject, c.KeyHash)
		if decided[id] {
			continue
		}
		decided[id] = true
		if c.Op == readauth.OpAdd {
			adds[id] = key
		}
	}
	return adds
}

// methodIdentity names a method across the list and the changes: the provider and the subject of a provider identity,
// or the key hash of a passkey.
func methodIdentity(provider, subject, keyHash string) string {
	if keyHash != "" {
		return provider + " " + keyHash
	}
	return provider + " " + subject
}

func oldestApplied(changes []*ownerv1.AppliedMethodChange) uint64 {
	if len(changes) == 0 {
		return 0
	}
	return changes[len(changes)-1].GetAppliedAt()
}

// MethodLabel is the coordination service's text for m: the email, the GitHub login, or the passkey's name, "" for none.
func MethodLabel(m *ownerv1.SignInMethod) string {
	return SignInMethod{Email: m.GetEmail(), Login: m.GetLogin(), PasskeyLabel: m.GetPasskeyLabel()}.Display()
}

// Display is the 1 of m's display fields that its kind has, and "" for none.
func (m SignInMethod) Display() string {
	switch {
	case m.Login != "":
		return m.Login
	case m.Email != "":
		return m.Email
	}
	return m.PasskeyLabel
}

func unixTime(s uint64) time.Time { return time.Unix(int64(s), 0).UTC() } //nolint:gosec // G115: held to 2^53-1 by the wire client
