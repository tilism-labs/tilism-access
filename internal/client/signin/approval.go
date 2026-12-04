package signin

import (
	"errors"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

// ErrTerminalSigner is an app form, outside a call into the app, on a device whose admin key the app's helper does not sign
// for: such a signer shows the owner no window of the change, so the form signs nothing.
var ErrTerminalSigner = errors.New("signin: this device's admin key signs with no window that shows you the change, so the Tilism Access app can't change your sign-in methods with it. Nothing was signed. Run the tilism signin command in a terminal, which shows you the change before you confirm it")

// Approval is how the owner says yes to a change before its touch. The zero Approval is the terminal's screen and y/N, and
// [SignerWindow] makes the signer's own window, which describes the signed bytes, the screen and the yes.
type Approval struct {
	window bool
	inCall bool
}

// SignerWindow is the approval of the app's forms, in a call into the app when inCall is set. In a call the admin key signs
// only through the call's callback, and outside one only through the `--signer-cmd` helper that the app's setup recorded.
func SignerWindow(inCall bool) Approval { return Approval{window: true, inCall: inCall} }

// confirm is the owner's yes to c before the hold that signs it, and for the terminal a no is [ErrDeclined]. The signer's
// window asks nothing here, because its yes is the signature.
func (a Approval) confirm(o Owner, c readauth.MethodChange, started, ends string) error {
	if a.window {
		return nil
	}
	if err := show(o.Out, c, started, ends); err != nil {
		return err
	}
	yes, err := o.Confirm("Sign this change with this device's key?")
	if err != nil {
		return err
	}
	if !yes {
		return ErrDeclined
	}
	return nil
}

// ready refuses, under the hold h, a device that can't give a's yes to what it would sign, before any call for the change.
// Outside a call the signer's window is [ErrTerminalSigner] for a signer that is not the app's helper, and a signing key
// that is not an admin key of head is [ErrNotAdminKey].
func (a Approval) ready(h Held, head policydoc.Doc) error {
	if !a.window {
		return nil
	}
	if !windowShown(a.inCall, h.AppHoldsKeys()) {
		return ErrTerminalSigner
	}
	pub, err := h.SignerKey()
	if err != nil {
		return err
	}
	if !head.IsAdminKey(pub) {
		return ErrNotAdminKey
	}
	return nil
}

func windowShown(inCall, appHolds bool) bool { return inCall || appHolds }
