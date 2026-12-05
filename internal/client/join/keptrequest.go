package join

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

// keptSuffix ends the name of a kept request, `<request_id>.kept`, which no pin, count, answer, way mark or record has.
const keptSuffix = ".kept"

// ConfirmLife is how long after its ts an approver that published a join request's device shows the confirmation code again:
// the [ConfirmWindow] a new device may wait for the publish, plus 30 seconds of skew.
const ConfirmLife = ConfirmWindow + pinSkew

func keptName(id string) string { return id + keptSuffix }

// Keep stores what this run's confirmation code is computed from, but never the code, in `<request_id>.kept` of pins, once
// the code matched and before the device is published. The file is made create-if-absent, so a rerun after a stop finds the
// first match's inputs. A stored that is not this request is [ErrStale] and a reveal that misses the commit is
// [agentdoc.ErrCommit], and nothing is kept for either.
func (r *Request) Keep(pins *Pins, m Matched, stored *ownerv1.StoredJoinRequest, reveal []byte) error {
	switch {
	case pins == nil:
		return errors.New("join: a join request is kept only in the store of OpenRequestPins")
	case r == nil || m.flow != agentdoc.FlowDeviceSignin || m.requestID != r.req.RequestID:
		return ErrNoJoin
	}
	if err := r.CheckSame(stored); err != nil {
		return err
	}
	if err := r.req.CheckReveal(reveal); err != nil {
		return err
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(&ownerv1.StoredJoinRequest{
		Request: stored.GetRequest(), Reveal: reveal, Identity: stored.GetIdentity(),
	})
	if err != nil {
		return fmt.Errorf("join: the kept request: %w", err)
	}
	return pins.keep(r.req.RequestID, raw)
}

// ConfirmKept computes the confirmation code from what [Request.Keep] kept, for a rerun after the run's own window has
// passed; a request that is not the kept one is [ErrStale] and a reveal that misses the commit is [agentdoc.ErrCommit]. It
// returns nil and no error when nothing is kept. Holding the device to a head that publishes it is the caller's.
func (r *Request) ConfirmKept(pins *Pins) (*Confirmation, error) {
	if pins == nil {
		return nil, errors.New("join: a join request is kept only in the store of OpenRequestPins")
	}
	kept, err := pins.KeptRequest(r.ID())
	if err != nil || kept == nil {
		return nil, err
	}
	if err := r.CheckSame(kept); err != nil {
		return nil, err
	}
	answer, err := pins.keptAnswer(r.ID())
	defer clear(answer)
	if err != nil {
		return nil, err
	}
	expected, err := r.Expect(kept.GetReveal(), answer, r.req.Head)
	defer expected.Forget()
	if err != nil {
		return nil, err
	}
	confirm, err := expected.confirmation()
	if err != nil {
		return nil, err
	}
	return &confirm, nil
}

// keep makes the kept request of the pinned join request id from raw, by create-if-absent, and takes one that is there already
// as the run's.
func (p *Pins) keep(id string, raw []byte) error {
	if err := p.pinned(id); err != nil {
		return err
	}
	if err := p.create(keptName(id), raw); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// KeptRequest is the request that [Request.Keep] kept for id, or nil with no error when nothing is kept; a file that does not
// decode is refused. Nothing in it is trusted before the caller verifies the request ([VerifyRequest]) and
// [Request.ConfirmKept] holds the reveal to its commit.
func (p *Pins) KeptRequest(id string) (*ownerv1.StoredJoinRequest, error) {
	if err := ownerv1.CheckID(id); err != nil {
		return nil, fmt.Errorf("join: the request pin: %w", err)
	}
	raw, err := p.readUpTo(keptName(id), maxKeptFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	kept := &ownerv1.StoredJoinRequest{}
	if err := proto.Unmarshal(raw, kept); err != nil || kept.GetRequest() == nil {
		return nil, &undecodedKeptError{path: filepath.Join(p.dir, keptName(id))}
	}
	return kept, nil
}

type undecodedKeptError struct{ path string }

func (e *undecodedKeptError) Error() string {
	return fmt.Sprintf("join: the kept request %s is not one that a run writes. Move it away", e.path)
}

// KeptRequests is every request that the store keeps ([Pins.KeptRequest]), for a caller that knows a device's label and not its
// request_id. A file that does not decode is left out of kept, with its error in undecoded, so 1 stray file can't stop the
// caller; any other failure is err, with nothing returned.
func (p *Pins) KeptRequests() (kept []*ownerv1.StoredJoinRequest, undecoded []error, err error) {
	names, err := privateDirNames(p.dir)
	if err != nil {
		return nil, nil, err
	}
	for _, name := range names {
		id, ok := strings.CutSuffix(name, keptSuffix)
		if !ok || ownerv1.CheckID(id) != nil {
			continue
		}
		one, err := p.KeptRequest(id)
		var bad *undecodedKeptError
		switch {
		case errors.As(err, &bad):
			undecoded = append(undecoded, err)
		case err != nil:
			return nil, nil, err
		case one != nil:
			kept = append(kept, one)
		}
	}
	return kept, undecoded, nil
}

// pinned is nil when id is a well-formed request_id with a pin in the store, which every file beside a pin needs.
func (p *Pins) pinned(id string) error {
	if err := ownerv1.CheckID(id); err != nil {
		return fmt.Errorf("join: the request pin: %w", err)
	}
	if _, err := os.Lstat(filepath.Join(p.dir, id)); err != nil {
		return fmt.Errorf("join: a request is kept only with its pin: %w", err)
	}
	return nil
}
