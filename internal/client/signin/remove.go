package signin

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

var (
	ErrNoSuchMethod = errors.New("signin: your account has no sign-in method of that number. Run tilism signin remove with no --method to see the list")
	ErrNoMethods    = errors.New("signin: the coordination service lists no sign-in method on your account, so there is nothing to remove")
)

const (
	startedRemoval = "This device started this removal."
	startedToggle  = "This device started this change."
)

const (
	offEnds = "Signing in with Google, GitHub and Apple stops for your account, and every Console session they opened ends. Passkeys and signing in from your devices still work."
	onEnds  = "Signing in with Google, GitHub and Apple works again for the identities that your account holds."
)

// Remove is `tilism signin remove [--method N]`: it takes method number n of the account's listed methods, or asks for it
// when n is 0, builds the removal from the listed method alone, and on the owner's yes signs and sends it. A number that
// the list doesn't hold is [ErrNoSuchMethod] before anything is shown or signed.
func (o Owner) Remove(ctx context.Context, n int) error {
	return o.removeListed(ctx, func(methods []*ownerv1.SignInMethod) (*ownerv1.SignInMethod, error) {
		if len(methods) == 0 {
			return nil, ErrNoMethods
		}
		if n == 0 {
			var err error
			if n, err = o.choose(methods); err != nil {
				return nil, err
			}
		}
		if n < 1 || n > len(methods) {
			return nil, ErrNoSuchMethod
		}
		return methods[n-1], nil
	})
}

// RemoveMethod is `tilism signin remove --method-id ID --json`: [Owner.Remove] with the method whose listed `id` equals
// id byte for byte. An id that the list doesn't hold is [ErrNotListed] before anything is shown or signed.
func (o Owner) RemoveMethod(ctx context.Context, id string) error {
	return o.removeListed(ctx, func(methods []*ownerv1.SignInMethod) (*ownerv1.SignInMethod, error) {
		for _, m := range methods {
			if m.GetId() == id {
				return m, nil
			}
		}
		return nil, ErrNotListed
	})
}

func (o Owner) removeListed(ctx context.Context, pick func([]*ownerv1.SignInMethod) (*ownerv1.SignInMethod, error)) error {
	methods, aud, err := o.listMethods(ctx)
	if err != nil {
		return err
	}
	m, err := pick(methods)
	if err != nil {
		return err
	}
	c, err := BuildRemove(m, aud, o.Now())
	if err != nil {
		return err
	}
	return o.confirmAndApply(ctx, c, startedRemoval, removalEnds(m))
}

// Toggle is `tilism signin providers off` (on false) and `on` (on true). Its document is shown, signed and sent as
// every change is.
func (o Owner) Toggle(ctx context.Context, on bool) error {
	aud, err := o.ownAudience(ctx)
	if err != nil {
		return err
	}
	change, err := newChangeID()
	if err != nil {
		return err
	}
	c, ends := readauth.MethodChange{Aud: aud, Change: change, Op: readauth.OpDisableProviders}, offEnds
	if on {
		c.Op, ends = readauth.OpEnableProviders, onEnds
	}
	return o.confirmAndApply(ctx, stamp(c, o.Now()), startedToggle, ends)
}

// BuildRemove is the removal of m, a method that ListSignInMethods listed, for aud, issued at now, with a fresh change ID
// and m's kind and attributes. A method whose attributes don't fit its kind is refused by [readauth.MethodChange.Encode]
// before anything is shown or signed.
func BuildRemove(m *ownerv1.SignInMethod, aud string, now time.Time) (readauth.MethodChange, error) {
	if m == nil {
		return readauth.MethodChange{}, errors.New("signin: no sign-in method to remove")
	}
	change, err := newChangeID()
	if err != nil {
		return readauth.MethodChange{}, err
	}
	email, _ := readauth.MethodEmail(m.GetEmail())
	c := stamp(readauth.MethodChange{
		Aud: aud, Change: change, Op: readauth.OpRemove, Provider: m.GetKind(), Subject: m.GetSubject(), Email: email,
		Login: m.GetLogin(), Credential: m.GetCredential(), KeyHash: m.GetKeyHash(),
	}, now)
	if _, err := c.Encode(); err != nil {
		return readauth.MethodChange{}, fmt.Errorf("signin: the coordination service lists this sign-in method with attributes that a removal can't hold, so nothing was signed: %w", err)
	}
	return c, nil
}

func (o Owner) ownAudience(ctx context.Context) (string, error) {
	h, err := o.Hold(ctx, o.firstWait())
	if err != nil {
		return "", err
	}
	defer h.Release()
	_, aud, err := audience(h.Account())
	return aud, err
}

func (o Owner) listMethods(ctx context.Context) ([]*ownerv1.SignInMethod, string, error) {
	h, err := o.Hold(ctx, o.firstWait())
	if err != nil {
		return nil, "", err
	}
	defer h.Release()
	acct := h.Account()
	service, aud, err := audience(acct)
	if err != nil {
		return nil, "", err
	}
	resp, err := coordinator.ListSignInMethods(ctx, service, acct.Tenant, h.Read)
	if err != nil {
		return nil, "", fmt.Errorf("signin: the coordination service didn't list your sign-in methods, so nothing changed: %w", err)
	}
	return resp.GetMethods(), aud, nil
}

// choose asks the owner which of methods to remove. An answer that is no number of the list is [ErrNoSuchMethod].
func (o Owner) choose(methods []*ownerv1.SignInMethod) (int, error) {
	var b strings.Builder
	b.WriteString("The coordination service lists these sign-in methods on your account:\n")
	for i, m := range methods {
		b.WriteString("  " + strconv.Itoa(i+1) + ". " + MethodText(m) + "\n")
	}
	if _, err := fmt.Fprint(o.Out, b.String()); err != nil {
		return 0, err
	}
	line, err := o.Ask("Which number do you want to remove?")
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		return 0, ErrNoSuchMethod
	}
	return n, nil
}

// MethodText is a listed method in prose: its provider and the service's display, Go-quoted because it is the service's
// word, such as `Google "owner@example.com"`.
func MethodText(m *ownerv1.SignInMethod) string {
	if label := publish.MethodLabel(m); label != "" {
		return providerName(m.GetKind()) + " " + strconv.Quote(label)
	}
	return providerName(m.GetKind())
}

func removalEnds(m *ownerv1.SignInMethod) string {
	return "Signing in with " + MethodText(m) + " stops, and every Console session it opened ends."
}
