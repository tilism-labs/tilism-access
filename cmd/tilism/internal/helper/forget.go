package helper

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const forgetAnswer = "refusing to forget the first policy"

func reanswer(err error, answer string) error {
	var r refusal
	if errors.As(err, &r) {
		_, reason, _ := strings.Cut(r.line, ": ")
		return refusal{answer + ": " + reason}
	}
	return err
}

// ownBaseline is the stored baseline of a call that signs a publish or a record: there is one, it opens, and this
// call's key is one of its admin keys.
func (c *call) ownBaseline(answer string) (*policydoc.Doc, error) {
	if !c.admin {
		return nil, refuse(answer, "the read key never signs in the namespace %q", "tlmaccess-policy")
	}
	if c.Policy == nil {
		return nil, refuse(answer, "this machine holds no policy")
	}
	doc, err := openPolicy(*c.Policy)
	if err != nil {
		return nil, reanswer(err, answer)
	}
	if doc.IsAdminKey(c.key) {
		return doc, nil
	}
	return nil, refuse(answer, "this Mac's key is not an admin key of the stored policy")
}

var recoveryWords = map[string]struct{ reason, kind, named, unmatched, matched string }{
	"recovery": {"forget the recovery policy you signed", "Forget recovery policy", "the recovery policy you signed",
		"a new recovery or a device invite", "a new recovery or a device invite"},
}

func (c *call) forgetFirstPublish(hash string) (*decoded, error) {
	if _, err := c.ownBaseline(forgetAnswer); err != nil {
		return nil, err
	}
	stored := "sha256:" + hex.EncodeToString(c.Policy.Hash[:])
	version := strconv.FormatUint(c.Policy.Version, 10)
	o := c.Origin
	if o == nil {
		o = &origin{}
	}
	var reason, kind, line string
	if w, ok := recoveryWords[o.Kind]; ok {
		seen, from := "This device has not seen the coordinator accept it", w.unmatched
		if o.Matched {
			seen, from = "This device was told that the coordinator accepted it", w.matched
		}
		reason, kind = w.reason, w.kind
		line = "Forget " + w.named + " (version " + version + ", " + stored + ")? " + seen +
			", and it will take the account's policy from " + from
	} else {
		switch {
		case c.Policy.Version != 1:
			return nil, refuse(forgetAnswer, "only version 1 is forgotten, and the stored policy is version %s", version)
		case o.Kind != "signed" || o.Matched || o.Before != nil:
			return nil, refuse(forgetAnswer, "only a version 1 that this machine signed with nothing stored before it, "+
				"and that no follow matched, is forgotten")
		}
		reason, kind = "forget the first policy you signed", "Forget first policy"
		line = "Forget the first policy you signed (version 1, " + stored + ")? The coordinator refused it, and you will sign a new one"
	}
	if hash != stored {
		return nil, refuse(forgetAnswer, "the hash is not the hash of the policy that this machine holds")
	}
	return &decoded{Description: description{Reason: reason, Kind: kind, Headlines: []string{line},
		Details: []detail{{"version", version}, {"policy hash", escape(stored)}}}}, nil
}
