//go:build unix

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/tilism-labs/tilism-access/internal/host/apply"
	"github.com/tilism-labs/tilism-access/internal/host/hostspool"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/pushanswer"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

// tallyOf counts each object in exactly 1 field, so one that t holds nowhere never reached a verdict and counts as
// failed.
func tallyOf(t hostspool.Tally, objects int) pushanswer.Tally {
	n := func(o verify.Outcome) uint64 { return uint64(max(0, t[o])) }
	out := pushanswer.Tally{Accepted: n(verify.Accepted), Deferred: n(verify.Deferred), Failed: n(hostspool.Failed), Refused: n(verify.Refused),
		Replay: n(verify.Replay), Stale: n(verify.Stale)}
	out.Failed += uint64(max(0, objects-countOf(t)))
	return out
}

func countOf(t hostspool.Tally) int {
	total := 0
	for _, n := range t {
		total += n
	}
	return total
}

func objectsOf(items []wire.Envelope, k wire.Kind) (n int) {
	for _, e := range items {
		if e.Kind == k {
			n++
		}
	}
	return n
}

var errNotLanded = errors.New("not everything in the push landed, which the answer says")

// receive applies the owner's push on standard input. The push is read in full, under its cap, before the state is opened, so that a slow sender holds no lock, and the inbox's own stages
// judge it, so a push gets no trust that a delivery would not. The exit is 1 when the push is refused, the run failed, or any line or object did not land.
func receive(ctx context.Context, e Env, _ []string) error {
	raw, err := io.ReadAll(io.LimitReader(e.Stdin, wire.MaxPush+1))
	if err != nil {
		return fmt.Errorf("read the push: %w", err)
	}
	push, err := wire.ParsePush(raw)
	if err != nil {
		return err
	}
	h, err := openHost(ctx, e)
	if err != nil {
		return err
	}
	defer h.close()
	if _, err := h.enrolment(ctx); err != nil {
		return err
	}
	tr, err := h.transport()
	if err != nil {
		return err
	}
	defer tr.Close()
	res := spool.ResultOfPush(push)
	in := &apply.Inbox{From: tr, Pushed: &res}
	// Begin runs once the run holds the state lock, so a run that never began has nothing to answer.
	ran := false
	t := apply.Trigger{Inbox: in, Begin: func(ctx context.Context) {
		ran = true
		h.begin(ctx, in)
	}}
	rep, err := h.pipelineRun(ctx, t, true, nil)
	if !ran {
		return err
	}
	ans := &pushanswer.Answer{Applied: h.applied(ctx), Dangers: uint64(len(rep.Dangers)),
		Grants:  tallyOf(rep.Pulled.Grants, objectsOf(push.Items, wire.KindGrants)),
		Records: tallyOf(rep.Pulled.Records, objectsOf(push.Items, wire.KindRevocation)),
		Refused: refusalTexts(push.Lines, rep.Pulled.Refusals), Unread: uint64(len(push.Lines)), V: outputVersion}
	aerr := answer(e, ans)
	if err == nil && (ans.Unread > 0 || !ans.Grants.Landed() || !ans.Records.Landed()) {
		err = errNotLanded
	}
	return errors.Join(err, aerr)
}

// refusalTexts are the answer's words for each refused line, then each refused object. Each is made printable and held to
// the length of a refusal notice.
func refusalTexts(lines []wire.LineRefusal, objects []string) []string {
	out := make([]string, 0, len(lines)+len(objects))
	for _, l := range lines {
		out = append(out, names.Plain(fmt.Sprintf("line %d was not read: %v", l.Line, l.Why), hostreport.MaxRefusedText))
	}
	for _, o := range objects {
		out = append(out, names.Plain(o, hostreport.MaxRefusedText))
	}
	return out
}
