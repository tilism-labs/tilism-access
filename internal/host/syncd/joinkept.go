//go:build unix

package syncd

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"time"

	"github.com/tilism-labs/tilism-access/internal/canon"
	spoolwire "github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

// keptName is sync's own file of the join codes that it keeps, which only sync opens. It holds each code's poll secret,
// so it is 0600.
const (
	keptName = "join-codes"
	keptMode = 0o600
)

// maxKept is the most codes that sync/join-codes holds. A take past it fails as a failed write of the file does, and
// the next step tries again.
const maxKept = 64

// keptLimits are canon's caps for sync/join-codes: maxKept codes of 9 values and at most 1 KiB each.
var keptLimits = canon.Limits{MaxBytes: maxKept<<10 + 64, MaxDepth: 3, MaxKey: len("confirmed"), MaxString: 1 << 10,
	MaxEntries: maxKept, MaxValues: 3 + maxKept*10, MaxHeld: 4 * (maxKept<<10 + 64)}

// errKept means that sync/join-codes, or the codes that sync is about to write to it, are not a file that decodeKept
// reads. It names no cause, because canon's refusal can quote a value and the file holds poll secrets.
var errKept = errors.New("syncd: not a file of kept join codes")

type keptFile struct {
	Codes []keptCode `bundle:"codes,omitempty"`
	V     uint64     `bundle:"v"`
}

// keptCode is what a restart needs to go on relaying 1 code. Ya and the offer stay out, because only a registration
// sends them, and message 1 holds them for as long as the code can be registered.
type keptCode struct {
	Answered  bool   `bundle:"answered,omitempty"`
	Confirmed bool   `bundle:"confirmed,omitempty"`
	Ends      int64  `bundle:"ends"`
	Handle    string `bundle:"handle,omitempty"`
	Over      bool   `bundle:"over,omitempty"`
	Pin       string `bundle:"pin"`
	Secret    string `bundle:"secret"`
	SID       string `bundle:"sid"`
	URL       string `bundle:"url"`
}

// encodeKept is the bytes of sync/join-codes for codes, which decodeKept reads back, so that sync never writes a file
// that its restart would refuse. More than maxKept codes are errKept.
func encodeKept(codes []*joinCode) ([]byte, error) {
	f := keptFile{Codes: make([]keptCode, 0, len(codes)), V: 1}
	for _, c := range codes {
		f.Codes = append(f.Codes, keptCode{Answered: c.answered, Confirmed: c.confirmed, Ends: c.ends.UnixMilli(), Handle: c.handle,
			Over: c.over, Pin: c.offer.CoordinatorPin, Secret: hex.EncodeToString(c.secret[:]), SID: hex.EncodeToString(c.offer.SID),
			URL: c.offer.CoordinatorURL})
	}
	b, err := canon.Encode(&f)
	if err == nil {
		_, err = decodeKept(b)
	}
	if err != nil {
		return nil, errKept
	}
	return b, nil
}

// decodeKept reads sync/join-codes strictly, and is errKept for anything else. A code that it returns has no client
// yet, and no Ya or offer.
func decodeKept(b []byte) ([]*joinCode, error) {
	f, err := canon.DecodeChecked(b, keptLimits, func(f keptFile) error {
		if f.V != 1 {
			return errKept
		}
		return nil
	})
	if err != nil {
		return nil, errKept
	}
	codes := make([]*joinCode, 0, len(f.Codes))
	for _, k := range f.Codes {
		sid, serr := hex.DecodeString(k.SID)
		secret, kerr := hex.DecodeString(k.Secret)
		if serr != nil || kerr != nil || len(sid) != spoolwire.JoinSIDSize || len(secret) != pollSecretSize {
			return nil, errKept
		}
		c := &joinCode{offer: spoolwire.JoinOffer{CoordinatorPin: k.Pin, CoordinatorURL: k.URL, SID: sid}, ends: time.UnixMilli(k.Ends),
			handle: k.Handle, answered: k.Answered, confirmed: k.Confirmed, over: k.Over}
		copy(c.secret[:], secret)
		codes = append(codes, c)
	}
	return codes, nil
}

// keep writes the codes to sync/join-codes, whole and synced, when they differ from what the file holds, and says
// whether the file holds them. A failure is logged, and the next step tries again.
func (r *joinRelay) keep() bool {
	b, err := encodeKept(r.codes)
	if err == nil && bytes.Equal(b, r.kept) {
		return true
	}
	if err == nil {
		err = r.side.WriteOwn(keptName, b, keptMode)
	}
	if err != nil {
		r.warn(keptName, err)
		return false
	}
	delete(r.warned, keptName)
	r.kept = b
	return true
}

// resume takes back the codes of sync/join-codes before the relay's first step. A file that does not read leaves no
// kept code except the over code of the message 1 that the outbox still holds, so that current does not register its
// sid again.
func (r *joinRelay) resume(now time.Time) {
	b, err := r.side.ReadOwn(keptName, keptLimits.MaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var codes []*joinCode
	if err == nil {
		codes, err = decodeKept(b)
	}
	if err != nil {
		r.log.Error("sync's kept join codes do not read, so sync resumes none of them and relays no more of the message 1 that the outbox holds",
			"file", keptName, "err", logText(err))
		r.holdOffered(now)
		return
	}
	for _, c := range codes {
		if c.api, err = r.client(c.offer.CoordinatorURL, c.offer.CoordinatorPin); err != nil {
			c.over = true
			r.warn(keptName, err)
		}
		if c.confirmed {
			c.wait = backoff{until: now.Add(r.t.joinWatch)}
		}
	}
	r.codes, r.kept = codes, b
}

// holdOffered takes the sid of the message 1 that the outbox holds as a code whose relay is over, with no poll secret,
// so that current finds it and registers nothing for it.
func (r *joinRelay) holdOffered(now time.Time) {
	o, err := r.side.JoinOffer()
	if err != nil {
		return
	}
	r.codes = []*joinCode{{offer: o, ends: now, over: true}}
}
