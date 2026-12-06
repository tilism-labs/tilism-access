package ownerv1

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/pkg/hostedca"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
)

// CheckBindRun refuses the anchor and the nonce of a run that BindHostedCA, or a bind job that relays it, carries: an anchor
// that [policydoc.CheckAnchor] refuses and a nonce that is not [hostedca.NonceLen] bytes.
func CheckBindRun(adminKeys []string, threshold uint32, nonce []byte) error {
	if n := len(nonce); n != hostedca.NonceLen {
		return fmt.Errorf("nonce is %d bytes, and a run's is %d", n, hostedca.NonceLen)
	}
	return policydoc.CheckAnchor(policydoc.Anchor{Keys: adminKeys, Threshold: int(threshold)})
}

// CheckBinding refuses a binding that [commonv1.ValidateEntry] refuses with a limit of [hostedca.MaxBinding], and one with
// other than [hostedca.Signatures] signatures. It does not verify them, which only the owner's device can.
func CheckBinding(b *commonv1.Entry) error {
	if err := commonv1.ValidateEntry(b, hostedca.MaxBinding); err != nil {
		return err
	}
	if n := len(b.GetSigs()); n != hostedca.Signatures {
		return fmt.Errorf("binding has %d signatures, and a binding has %d, the new routine_ca key's and the vendor relay key's", n, hostedca.Signatures)
	}
	return nil
}

func (x *BindHostedCARequest) Validate() error {
	return CheckBindRun(x.GetAdminKeys(), x.GetThreshold(), x.GetNonce())
}

// Validate refuses a response that sets no member of result, a binding that [CheckBinding] refuses, and a refusal other
// than REFUSAL_INVALID, the only 1 the hosted CA gives a bind job. A refusal is held to [checkRefusal] first, so that
// RELEASED and REVOKED get the message of every other response.
func (x *BindHostedCAResponse) Validate() error {
	// The members are read through their getters, because a oneof's wrapper can hold nil.
	switch r := x.GetResult().(type) {
	case *BindHostedCAResponse_Binding:
		return CheckBinding(x.GetBinding())
	case *BindHostedCAResponse_Refusal:
		if err := checkRefusal(x.GetRefusal()); err != nil {
			return err
		}
		if x.GetRefusal() != Refusal_REFUSAL_INVALID {
			return fmt.Errorf("refusal is %s, and a bind job's only refusal is %s", x.GetRefusal(), Refusal_REFUSAL_INVALID)
		}
		return nil
	case nil:
		return errors.New("result is unset")
	default:
		return fmt.Errorf("unknown result %T", r)
	}
}
