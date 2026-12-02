package publish

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

// withheld reads what the host of server still gives that the owner removed in target. Nothing is read unless the report is
// [enrol.Refusing] and names an applied document below target's version, and a document that can't be fetched or verified
// gives 1 [enrol.WithheldUnknown].
func (r servedReader) withheld(ctx context.Context, server string, target servedHead, report hostreport.AppliedReport) []enrol.Finding {
	if !enrol.Refusing(report) || report.Version >= target.head.Grants.Version {
		return nil
	}
	entry, _, err := r.documentAt(ctx, server, report.Hash)
	if err != nil {
		return []enrol.Finding{enrol.WithheldUnknown(report, "it can't be read", err)}
	}
	applied, err := r.head(ctx, server, entry)
	if err != nil {
		return []enrol.Finding{enrol.WithheldUnknown(report, "it does not verify under your keys", err)}
	}
	removed, err := policy.Withheld(applied.head.Grants, target.head.Grants)
	if err != nil {
		return []enrol.Finding{enrol.WithheldUnknown(report, "it can't be compared with your document", err)}
	}
	return enrol.Withheld(report, removed)
}

// Withheld is [servedReader.withheld] for `tilism host push`, where sent is the held document that the push sent last, or nil when none is held for
// server. It reads the stored head under a short hold of the locks ([keys.Admin.TakeSnapshot]) and compares with no lock held. Any step that fails is 1
// [enrol.WithheldUnknown] that says why.
func (p Publisher) Withheld(ctx context.Context, server string, report hostreport.AppliedReport, sent *held.Document) []enrol.Finding {
	if !enrol.Refusing(report) {
		return nil
	}
	out, err := p.withheldOf(ctx, server, report, sent)
	if err == nil {
		return out
	}
	var said ownWords
	if errors.Is(err, keys.ErrGrantsRollback) || errors.As(err, &said) {
		return []enrol.Finding{enrol.WithheldUnknown(report, err.Error(), nil)}
	}
	return []enrol.Finding{enrol.WithheldUnknown(report, "this device could not read the documents to compare", err)}
}

// ownWords is a failure of [Publisher.Withheld] whose whole text is the device's own, so [enrol.WithheldUnknown] says it
// unquoted. A cause in it, which may hold the coordination service's words, is already quoted and clipped.
type ownWords string

func (e ownWords) Error() string { return string(e) }

// withheldOf is [Publisher.Withheld] before its failure is made a finding: the snapshot, the reads with no lock held, and the
// save of a floor that rose. A save that [keys.Snapshot.Keep] dropped ends nothing, because the next read raises the floor.
func (p Publisher) withheldOf(ctx context.Context, server string, report hostreport.AppliedReport, sent *held.Document) ([]enrol.Finding, error) {
	var local withheldLocal
	snap, err := p.Admin.TakeSnapshot(ctx, func(paths localstate.Paths, s keys.State) (err error) {
		local, err = p.readWithheldLocal(ctx, paths, s)
		return err
	})
	if err != nil {
		return nil, err
	}
	v, err := p.verifier(ctx, snap.Paths)
	if err != nil {
		return nil, err
	}
	reader := servedReaderOver(v, local.service, &snap.State, local.read, local.head.Doc())
	target, rose, err := withheldTarget(ctx, local.service, &snap.State, local.read, reader, server, sent)
	if err != nil {
		return nil, err
	}
	out := reader.withheld(ctx, server, target, report)
	if rose {
		if err := snap.Keep(ctx, func() error { return p.keepFloors(snap.Paths, snap.State) }); err != nil && !keys.Dropped(err) {
			return nil, err
		}
	}
	return out, nil
}

type withheldLocal struct {
	head    policydoc.Parsed
	service *svc.Service
	read    coordinator.Signer
}

func (p Publisher) readWithheldLocal(ctx context.Context, paths localstate.Paths, s keys.State) (withheldLocal, error) {
	if !s.Published || s.Head == nil {
		return withheldLocal{}, errors.New("this device has published no policy")
	}
	head, err := p.StateHead(ctx, paths, s)
	if err != nil {
		return withheldLocal{}, err
	}
	service, err := s.Service()
	if err != nil {
		return withheldLocal{}, err
	}
	readKey, err := p.Admin.OpenReadKey(ctx, paths.Owner, s)
	if err != nil {
		return withheldLocal{}, err
	}
	return withheldLocal{head: head, service: service, read: readKey.Read}, nil
}

// withheldTarget is the document that [Publisher.Withheld] compares a refusing host's applied document with: sent, verified by
// reader, or the head that the service serves for server when sent is nil, which may raise a floor of s (rose).
func withheldTarget(ctx context.Context, service *svc.Service, s *keys.State, read coordinator.Signer, reader servedReader, server string, sent *held.Document) (target servedHead, rose bool, err error) {
	if sent != nil {
		entry, err := sent.Entry()
		if err != nil {
			return servedHead{}, false, err
		}
		h, err := reader.head(ctx, server, entry)
		if err != nil {
			return servedHead{}, false, ownWords("the document that this device sent does not verify under your keys: " + quoteCause(err))
		}
		return h, false, nil
	}
	served, stuck, rose, err := readServedHeads(ctx, service, s, read, reader, []string{server})
	switch {
	case err != nil:
		return servedHead{}, false, err
	case stuck[server] != "":
		return servedHead{}, false, errors.New(stuck[server])
	}
	h, ok := served[server]
	if !ok {
		return servedHead{}, false, fmt.Errorf("the coordination service holds no grants document of %q", server)
	}
	return h, rose, nil
}
