package publish

import (
	"context"
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/hostedca"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/svc"
)

const hostCAAdvice = "tilism ca host SERVER makes a server of yours the routine CA"

type hostedDefault struct {
	call     coordinator.Signer
	verifier sigdoc.Verifier
}

// hostedDefaultFor is nil when p does not give the hosted CA by default or head names a routine CA already, because a head
// with a CA is moved by `tilism ca managed` and `tilism ca host` and by nothing else.
func (p Publisher) hostedDefaultFor(head policydoc.Doc, call coordinator.Signer, v sigdoc.Verifier) *hostedDefault {
	if !p.hostedByDefault || head.RoutineCA != "" {
		return nil
	}
	return &hostedDefault{call: call, verifier: v}
}

// hostedMoveOf runs before the compile that the publish signs, because a policy.yaml with routine grants compiles only once the CA is
// named. A grant refused under a vendor-held CA, or a service that hosts no CA, returns a [hostedDeclined] rather than an error. Every
// other refusal ends the publish with nothing signed.
func (p Publisher) hostedMoveOf(ctx context.Context, paths localstate.Paths, service *svc.Service, s keys.State, followed policydoc.Parsed, h hostedDefault) (*CAMove, *hostedDeclined, error) {
	data, err := policyFileData(paths)
	if err != nil {
		return nil, nil, err
	}
	found, err := policy.VendorFindings(data)
	switch {
	case err != nil:
		return nil, nil, nil //nolint:nilerr,nilnil // the compile that follows reports the findings of a file that does not decode
	case len(found) > 0:
		return nil, &hostedDeclined{
			why:    fmt.Sprintf("Tilism Access's hosted CA can't hold your routine CA while policy.yaml has these grants:\n%s", listFindings(found)),
			wayOut: fmt.Sprintf("Drop them from policy.yaml and run %s to give the hosted CA your routine CA, or %s", managedCommand, hostCAAdvice),
		}, nil
	}
	relay, err := p.RelayPins.Lookup(service)
	if errors.Is(err, hostedca.ErrUnpinned) {
		return nil, notHosted, nil
	}
	if err != nil {
		return nil, nil, err
	}
	src := policy.NextSources(s, followed.Doc(), followed.Hash(), p.Admin.Now(), p.Life)
	anchor := policydoc.Doc{Tenant: src.Tenant, AdminKeys: src.AdminKeys, AdminThreshold: src.AdminThreshold}
	move, err := bindHostedCA(ctx, hostedBind{service: service, sign: h.call, verifier: h.verifier, head: anchor, relay: relay})
	switch {
	case errors.Is(err, ErrCANotHosted):
		return nil, notHosted, nil
	case err != nil:
		return nil, nil, err
	}
	return &move, nil, nil
}

type hostedDeclined struct {
	why    string
	wayOut string
}

var notHosted = &hostedDeclined{why: "Your coordination service hosts no routine CA.", wayOut: hostCAAdvice}

// holdHostedCA holds doc to the anchor of move's run, because the hosted CA takes only a head of it, and then tells the owner
// what the key can sign before the diff that names the hosted CA.
func (p Publisher) holdHostedCA(head, doc policydoc.Doc, move CAMove) error {
	if err := move.beforeAsk(doc); err != nil {
		return err
	}
	p.sayManagedChoice(head, move)
	return nil
}

// tellDeclined is said after compileErr, so that no line claims what the publish then does not do. A compile that succeeded
// adds the agent with no routine CA, and one refused for a routine grant adds nothing and says the way out.
func (p Publisher) tellDeclined(d hostedDeclined, compileErr error) error {
	switch {
	case compileErr == nil:
		say(p.Admin.Out, "%s This publish adds the agent with no routine CA. %s.\n", d.why, d.wayOut)
		return nil
	case errors.Is(compileErr, policy.ErrRefused):
		say(p.Admin.Out, "%s\n", d.why)
		return fmt.Errorf("%w: nothing was published and the agent was not added, because policy.yaml can't be published with no routine CA. %s", compileErr, d.wayOut)
	}
	return compileErr
}
