package keys

import (
	"io"

	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
)

const setupDocVersion = 1

// setupDoc holds only public facts, because [Key] does not carry a secret of the signer.
type setupDoc struct {
	V           int          `json:"v"`
	Key         setupKeyDoc  `json:"key"`
	AnchorFlags string       `json:"anchor_flags"`
	Recovery    *recoveryDoc `json:"recovery"`
	WaitingFor  []string     `json:"waiting_for"`
}

type setupKeyDoc struct {
	Label   string `json:"label"`
	Pub     string `json:"pub"`
	Storage string `json:"storage"`
}

func writeSetupDoc(w io.Writer, s State, k Key) error {
	flags, err := AnchorFlags(s)
	if err != nil {
		return err
	}
	return jsondoc.Write(w, setupDoc{
		V:           setupDocVersion,
		Key:         setupKeyDoc{Label: k.Label, Pub: k.Pub, Storage: k.Storage},
		AnchorFlags: flags,
		Recovery:    recoveryDocOf(s),
		WaitingFor:  s.SetupWaits(),
	})
}

const accountDocVersion = 1

// accountDoc holds only public facts and is built from the state, never from the token's bytes.
type accountDoc struct {
	V          int              `json:"v"`
	Account    accountFieldsDoc `json:"account"`
	Recovery   *recoveryDoc     `json:"recovery"`
	WaitingFor []string         `json:"waiting_for"`
}

type accountFieldsDoc struct {
	Tenant string `json:"tenant"`
	URL    string `json:"url"`
	Pin    string `json:"pin"`
}

func writeAccountDoc(w io.Writer, s State) error {
	return jsondoc.Write(w, accountDoc{
		V:          accountDocVersion,
		Account:    accountFieldsDoc{Tenant: s.Tenant, URL: s.CoordinatorURL, Pin: s.CoordinatorPin},
		Recovery:   recoveryDocOf(s),
		WaitingFor: s.SetupWaits(),
	})
}

// recoveryDoc is the 3 values that a recovery needs and the policy can't give before the device holds a head. They are
// spelled as the policy spells its tenant and services object, and not as [accountFieldsDoc].
type recoveryDoc struct {
	Tenant         string `json:"tenant"`
	CoordinatorURL string `json:"coordinator_url"`
	CoordinatorPin string `json:"coordinator_pin"`
}

func recoveryDocOf(s State) *recoveryDoc {
	if s.Tenant == "" {
		return nil
	}
	return &recoveryDoc{Tenant: s.Tenant, CoordinatorURL: s.CoordinatorURL, CoordinatorPin: s.CoordinatorPin}
}
