package ownerchange

import (
	"time"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

const (
	EndApproved = "approved"
	EndDenied   = "denied"
	EndExpired  = "expired"
)

type Version struct {
	Doc         policydoc.Doc
	PublishedAt time.Time
	Signer      string
}

// Denial is the service's OWNER_CHANGE_DENIED row of 1 change, which is its word and no signature's. Device is the label of
// the denying owner device, and "" for a Console denial, whose SessionKey is the fingerprint of the denying session's admin
// key.
type Denial struct {
	At         time.Time
	Device     string
	SessionKey string
}

// Ended is how 1 owner change ended. Device is the label of the owner device that approved or denied it, and "" for the
// Console and for an expiry.
type Ended struct {
	End        string
	At         time.Time
	Device     string
	Console    bool
	SessionKey string
}

// Answer is how c ended, by its sources in order: a denial row of the service ([denied]) wins whatever the chain later
// holds, then the chain that this device followed ([approved]), then the clock ([expired]). ok is false for a change still
// pending by now.
func Answer(c Change, denial *Denial, chain []Version, now time.Time) (e Ended, ok bool) {
	if e, ok := denied(denial); ok {
		return e, true
	}
	if e, ok := approved(c, chain); ok {
		return e, true
	}
	return expired(c, now)
}

func denied(d *Denial) (Ended, bool) {
	if d == nil {
		return Ended{}, false
	}
	return Ended{End: EndDenied, At: d.At, Device: d.Device, Console: d.Device == "", SessionKey: d.SessionKey}, true
}

// approved is the end that chain gives c, taken from the first version from the ask to [Change.ExpiresAt] that holds it. So a
// later version that takes the change back leaves it approved, and a version after the expiry approves nothing.
func approved(c Change, chain []Version) (Ended, bool) {
	for i, v := range chain {
		after := !v.PublishedAt.Before(c.AskedAt)
		switch {
		case !after && (i+1 == len(chain) || !chain[i+1].PublishedAt.Before(c.AskedAt)) && c.HeldBy(v.Doc):
			return Ended{End: EndApproved, At: c.AskedAt, Device: v.Signer}, true
		case after && !v.PublishedAt.After(c.ExpiresAt()) && c.HeldBy(v.Doc):
			return Ended{End: EndApproved, At: v.PublishedAt, Device: v.Signer}, true
		}
	}
	return Ended{}, false
}

func expired(c Change, now time.Time) (Ended, bool) {
	if !now.After(c.ExpiresAt()) {
		return Ended{}, false
	}
	return Ended{End: EndExpired, At: c.ExpiresAt()}, true
}
