package helper

import (
	"crypto/ed25519"
	"errors"
	"strings"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
)

// deviceToken is a device token that the app read, with the anchor check that its signer shows beside the tenant and
// the version. Line is the token as it reads, secret included.
type deviceToken struct {
	Label       string `json:"label"`
	Tenant      string `json:"tenant"`
	URL         string `json:"url"`
	Pin         string `json:"pin"`
	InviteID    string `json:"invite_id"`
	InviteHash  hash32 `json:"invite_hash"`
	Version     uint64 `json:"version"`
	Hash        hash32 `json:"hash"`
	AnchorCheck string `json:"anchor_check"`
	Line        string `json:"line"`
}

func (c *call) deviceToken() (*deviceToken, error) {
	var seed [ed25519.SeedSize]byte
	defer clear(seed[:])
	k := agentdoc.DeviceToken
	w, err := k.Read(string(c.Stdin), &seed)
	if errors.Is(err, k.Malformed) {
		return nil, k.Malformed // without the reason, which the CLI adds for its own reader
	} else if err != nil {
		return nil, err
	}
	check, err := agentdoc.AnchorCheck(w.InviteHash, w.Hash)
	t := &deviceToken{Label: w.Name, Tenant: w.Tenant, URL: w.URL, Pin: w.Pin, InviteID: w.InviteID,
		InviteHash: w.InviteHash, Version: w.Version, AnchorCheck: check, Line: w.Text(k.Word, seed[:])}
	if err != nil || t.Hash.UnmarshalText([]byte(strings.TrimPrefix(w.Hash, "sha256:"))) != nil {
		return nil, k.Malformed
	}
	return t, nil
}
