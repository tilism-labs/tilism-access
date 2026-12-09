package helper

import (
	"bytes"
	"strconv"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

// describeKeyList describes a key list signed on its own. The helper signs only the list that its stored policy gives,
// so the list widens nothing.
func describeKeyList(c *call, m message) (*decoded, error) {
	list, err := policydoc.DecodeKeyList(m.message)
	if err != nil {
		return nil, refuse(toSignAnswer, "the key list is refused: %v", err)
	}
	if c.Policy == nil {
		return nil, refuse(toSignAnswer, "the key list is refused: this device has signed no policy to build it from")
	}
	head, err := openPolicy(*c.Policy)
	if err != nil {
		return nil, err
	}
	if !tiedKeyList(*head, c.Policy.Document, m.message) {
		return nil, refuse(toSignAnswer, "the key list is refused: it is not the list of the stored policy")
	}
	lines, reason := order([]dropLine{{neutral, "Confirm the keys of your account", ""}})
	return signed(m, description{Reason: reason, Kind: "Key list", Headlines: lines, Details: []detail{
		{"policy version", strconv.FormatUint(list.Version, 10)},
		{"admin keys", strconv.Itoa(list.AdminKeys.Len())},
		{"read keys", strconv.Itoa(list.ReadKeys.Len())},
	}}), nil
}

func tiedKeyList(d policydoc.Doc, raw, list []byte) bool {
	want, err := policydoc.EncodeKeyList(policydoc.NewKeyList(d, policydoc.Hash(raw)))
	return err == nil && bytes.Equal(want, list)
}
