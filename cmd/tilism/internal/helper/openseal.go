package helper

import (
	"crypto/ecdh"
	"errors"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

// open-seal takes 2 calls, because the seal key's agreement is made where the key is held, outside Go. Both run every
// step on the same stdin, so neither keeps state between them.

const (
	sealAnswer       = "refusing to open this seal"
	sealFraming      = "bad open-seal framing"
	maxSeal          = 8192
	maxInviteKeyLine = 1024
)

type openSealAnswer struct {
	Agree []byte `json:"agree,omitempty"`
	Nonce []byte `json:"nonce,omitempty"`
}

type agreement struct {
	public *ecdh.PublicKey
	dh     []byte
	asked  []byte
}

var errAskAgreement = errors.New("helper: the app has not made the agreement yet")

func (a *agreement) PublicKey() *ecdh.PublicKey { return a.public }

func (a *agreement) Curve() ecdh.Curve { return ecdh.P256() }

func (a *agreement) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	if a.dh == nil {
		a.asked = remote.Bytes()
		return nil, errAskAgreement
	}
	return a.dh, nil
}

func (r *request) openSeal() (*openSealAnswer, error) {
	in, ok := chunks(r.Stdin, 2)
	if !ok || len(in) != 2 || len(in[0]) > maxSeal || len(in[1]) > maxInviteKeyLine {
		return nil, refusal{sealFraming}
	}
	pub, err := names.SealKey(r.SealPub)
	if err != nil {
		return nil, refuse(sealAnswer, "the app's seal-pub answer is not a P-256 point in its 1 spelling")
	}
	key := &agreement{public: pub, dh: r.Agreement}
	nonce, err := agentdoc.OpenOwnEntry(in[0], key, string(in[1]))
	switch {
	case key.asked != nil && r.Agreement == nil:
		return &openSealAnswer{Agree: key.asked}, nil
	case err != nil:
		return nil, refuse(sealAnswer, "%s", sealReason(err))
	}
	return &openSealAnswer{Nonce: nonce}, nil
}

func sealReason(err error) string {
	for _, r := range []struct {
		err  error
		name string
	}{{agentdoc.ErrSeal, "Seal"}, {bundle.ErrScope, "Scope"}, {bundle.ErrKey, "Key"}, {bundle.ErrName, "Name"}} {
		if errors.Is(err, r.err) {
			return r.name
		}
	}
	return "Invalid"
}
