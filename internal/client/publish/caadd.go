package publish

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// The refusals of a routine CA that a server's own keys would name, which `host add --ca`, `host join --ca` and `tilism ca
// host` make before anything is signed. None holds key material.
var (
	// ErrCAKey is a server that sent no routine CA key, in its enrol answer, its join's offer or its latest report.
	ErrCAKey = errors.New("publish: the server has no key for a routine CA")
	// ErrCACustody is a server whose routine CA key sits in a file, which the owner did not accept with --no-tpm.
	ErrCACustody = errors.New("publish: the server's routine CA key would sit unencrypted in a file on its disk")
	// ErrCAKeyHeld is a server whose routine CA key or relay key is a key that the head already holds, which ends a join
	// with the offer-refused reason ca-key-in-use.
	ErrCAKeyHeld = errors.New("publish: the server offered a routine CA key that your account already uses")
)

// CAChoice is the owner's choice to make a server the routine CA with the keys that it sent: CA is --ca, and NoTPM is
// --no-tpm, which accepts a routine CA key that the server holds in a file. NoTPM comes only with CA.
type CAChoice struct{ CA, NoTPM bool }

// Check holds the 2 flags to their rule before anything is read, and returns a [UsageError].
func (c CAChoice) Check() error {
	if c.NoTPM && !c.CA {
		return &UsageError{errors.New("--no-tpm comes only with --ca")}
	}
	return nil
}

func (c CAChoice) words() []string {
	var out []string
	if c.CA {
		out = append(out, "--ca")
	}
	if c.NoTPM {
		out = append(out, "--no-tpm")
	}
	return out
}

// caOf is the routine CA that the server called name would be with keys k under the owner's choice c. It checks in order the
// key ([caKeyOf]), its custody ([caCustodyOf]), and that head holds neither key ([caNotHeld]).
func caOf(head policydoc.Doc, name string, k hostreport.CAKeys, c CAChoice) (CAMove, error) {
	if err := caKeyOf(k, noCAKeyAtAdd(name)); err != nil {
		return CAMove{}, err
	}
	if err := caCustodyOf(name, k, c); err != nil {
		return CAMove{}, err
	}
	held := fmt.Sprintf("%s offered a routine CA key that your account already uses, so it wasn't added. Reinstall Tilism Access on %[1]s, then add it again", name)
	if err := caNotHeld(head, name, k, held); err != nil {
		return CAMove{}, err
	}
	return CAMove{CA: k.Pub, Relay: k.RelayPub, Name: name}, nil
}

func caKeyOf(k hostreport.CAKeys, noKey string) error {
	if k.Held() {
		return nil
	}
	return fmt.Errorf("%w. %s", ErrCAKey, noKey)
}

func noCAKeyAtAdd(name string) string {
	return fmt.Sprintf("%s has no key for a routine CA, so it can't sign your agents' certificates. Add it without --ca, and run tilism ca host %[1]s once it can", name)
}

// caCustodyOf is [ErrCACustody] for a key in a file that c does not accept with --no-tpm. --no-tpm never refuses a TPM key.
func caCustodyOf(name string, k hostreport.CAKeys, c CAChoice) error {
	if k.Custody != hostreport.CustodyFile || c.NoTPM {
		return nil
	}
	return fmt.Errorf("%w. %s has no TPM, so its routine CA key would sit unencrypted in a file on its disk. Run it again with --no-tpm if you accept that", ErrCACustody, name)
}

// caNotHeld refuses with [ErrCAKeyHeld] a key of k that a key field of head holds, because a server that reports the current
// CA's pair would have the owner see the CA move while the old CA keeps signing. A head that names k on name already is
// [ErrCAUnchanged], which publishes nothing.
func caNotHeld(head policydoc.Doc, name string, k hostreport.CAKeys, held string) error {
	switch {
	case head.CAHost.Name == name && head.RoutineCAOperator == names.OperatorCustomer && sameKeyLine(head.RoutineCA, k.Pub) && sameKeyLine(head.CAHost.RelayKey, k.RelayPub):
		return ErrCAUnchanged
	case head.HoldsSecret(k.Pub) || head.HoldsSecret(k.RelayPub):
		return fmt.Errorf("%w. %s", ErrCAKeyHeld, held)
	}
	return nil
}

func sameKeyLine(line string, k ssh.PublicKey) bool {
	held, err := names.KeyLine(line)
	if err != nil || held == nil || k == nil {
		return false
	}
	return bytes.Equal(held.Marshal(), k.Marshal())
}

// HostedCA is the `ca_moves_from` of a head whose routine CA the vendor runs. A server name has no `@`, so it is never a
// server's.
const HostedCA = "@hosted"

// caHolder is who runs the routine CA that head names: the name of the CA host when the owner runs it, [HostedCA] when the
// vendor runs it, and "" when head names no routine CA.
func caHolder(head policydoc.Doc) string {
	switch {
	case head.RoutineCA == "":
		return ""
	case head.VendorOperated():
		return HostedCA
	}
	return head.CAHost.Name
}

// caMovesFrom is the routine CA that making server the CA replaces under head: [caHolder], except "" when head names server
// already. It is the 1 reader of which CA a move replaces, for the words before the approval and for the join's document.
func caMovesFrom(head policydoc.Doc, server string) string {
	if holder := caHolder(head); holder != server {
		return holder
	}
	return ""
}

func (p Publisher) sayCAChoice(head policydoc.Doc, m CAMove) {
	say(p.Admin.Out, "Signing this makes %s your routine CA (key %s), so it signs your agents' everyday certificates. Keep agents off it.\n", m.Name, ssh.FingerprintSHA256(m.CA))
	switch from := caMovesFrom(head, m.Name); from {
	case "":
	case HostedCA:
		say(p.Admin.Out, "Your routine CA is Tilism Access's hosted CA now. Once this publish is out it signs nothing for you, and %s signs in its place.\n", m.Name)
	default:
		say(p.Admin.Out, "Your routine CA is on %s now. Once this publish is out %s signs nothing, and tilism ca uninstall %s removes its key.\n", from, from, from)
	}
}
