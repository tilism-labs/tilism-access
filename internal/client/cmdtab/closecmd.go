package cmdtab

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tilism-labs/tilism-access/internal/client/closure"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer"
)

const closeVersion = 1

// closeDoc is the document that `account close --json` prints at every end but exit 2 and 75 and an end before the head is
// followed. Every key is always present, and its lists are never nil.
type closeDoc struct {
	V         int            `json:"v"`
	Tenant    string         `json:"tenant"`
	Head      closeHead      `json:"head"`
	CreatedAt *string        `json:"created_at"`
	Methods   []closeMethod  `json:"methods"`
	Servers   int            `json:"servers"`
	Agents    int            `json:"agents"`
	Devices   int            `json:"devices"`
	Need      closeNeed      `json:"need"`
	Signs     *string        `json:"signs"`
	Signed    []string       `json:"signed"`
	Deleted   bool           `json:"deleted"`
	Ended     *endAccountDoc `json:"ended"`
	Stop      *string        `json:"stop"`
}

type closeHead struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash"`
}

type closeMethod struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

type closeNeed struct {
	Threshold uint64   `json:"threshold"`
	SignedBy  []string `json:"signed_by"`
	Met       bool     `json:"met"`
}

// closeStops is the 1 table from the end of a run to its stop word. A sentinel is matched with errors.Is, so a step may
// wrap it, and an end that no row names is `other`.
var closeStops = []struct {
	err error
	id  string
}{
	{closure.ErrTooFewDevices, "too-few-devices"},
	{closure.ErrCandidateRefused, "candidate-refused"},
	{closure.ErrMethodsUnread, "methods-unread"},
	{closure.ErrDeclined, "declined"},
	{signer.ErrDeclined, "declined"},
	{signer.ErrOwnerDenied, "declined"},
	{closure.ErrHeadMoved, "head-moved"},
	{closure.ErrExpired, "expired"},
	{closure.ErrClockOff, "clock-off"},
	{closure.ErrService, "service"},
	{closure.ErrRefused, "refused"},
	{closure.ErrNotKnown, "not-known"},
	{closure.ErrEndFailed, "end-failed"},
}

func closeStopOf(err error) string {
	for _, s := range closeStops {
		if errors.Is(err, s.err) {
			return s.id
		}
	}
	return "other"
}

func accountCloseHandler(ctx context.Context, c *Call) error {
	return accountCloseOver(closure.Owner{Admin: c.adminFor()}.Flow())(ctx, c)
}

// accountCloseOver holds the flags to their rules before anything is read. A --confirm-tenant or --confirm-head that is
// not the state's or the head's is exit 2 with nothing on stdout, and an end before the head was followed prints only its
// `tilism:` line.
func accountCloseOver(flow closure.Flow) Handler {
	return func(ctx context.Context, c *Call) error {
		in, err := c.closeInput(signer.InProcess(ctx))
		if err != nil {
			return &ExitError{ExitUsage, err}
		}
		res, err := flow.Run(ctx, in)
		if errors.Is(err, closure.ErrOtherTenant) || errors.Is(err, closure.ErrHeadNotConfirmed) {
			return &ExitError{ExitUsage, err}
		}
		if !res.Followed {
			return err
		}
		if !c.Has("json") {
			c.printClosed(res, err)
			return err
		}
		return errors.Join(jsondoc.Write(c.Stdout, newCloseDoc(res, err)), err)
	}
}

// closeInput is the run's input from the flags. --confirm-head is the `--json` form's yes, so the terminal form, which asks,
// takes none, and a call into the app, which has no stdin to ask on, runs only the `--json` form.
func (c *Call) closeInput(inCall bool) (closure.Input, error) {
	if len(c.Args) > 0 || !c.Has("confirm-tenant") {
		return closure.Input{}, errors.New("account close takes --confirm-tenant T, the tenant of the account that it closes, and no argument. Run tilism help account close for its form")
	}
	in := closure.Input{Tenant: flagValue(c, "confirm-tenant"), ConfirmHead: flagValue(c, "confirm-head")}
	switch {
	case inCall && !c.Has("json"):
		return closure.Input{}, errors.New("a call into the app runs account close --json alone, because it has no stdin to ask on")
	case !c.Has("json") && c.Has("confirm-head"):
		return closure.Input{}, errors.New("--confirm-head is the yes of account close --json, and the terminal asks for its own")
	case c.Has("confirm-head") && !names.ValidPreviousHash(in.ConfirmHead):
		return closure.Input{}, errors.New("--confirm-head takes the head's hash that account close --json printed, sha256: and 64 lower-case hex digits")
	case c.Has("json"):
		in.Preview = !c.Has("confirm-head")
	default:
		in.Ask = c.askClose
	}
	return in, nil
}

func (c *Call) askClose(r closure.Result) error {
	for _, line := range closure.Screen(r) {
		_, _ = fmt.Fprintln(c.Stderr, line)
	}
	if r.Signs == "" {
		return nil
	}
	yes, err := c.adminFor().Confirm(bufio.NewReader(c.Stdin), "Close your account "+names.AccountName(r.Tenant)+"?")
	if err != nil {
		return err
	}
	if !yes {
		return closure.ErrDeclined
	}
	return nil
}

func (c *Call) printClosed(r closure.Result, err error) {
	if err != nil {
		return
	}
	name := names.AccountName(r.Tenant)
	switch {
	case r.Deleted && r.Ended != nil:
		_, _ = fmt.Fprintf(c.Stdout, "Your account %s is closed, and this device no longer holds it.\n", name)
		for _, line := range endAccountLines(r.Ended) {
			_, _ = fmt.Fprintln(c.Stdout, line)
		}
	case len(r.Signed) > 0:
		_, _ = fmt.Fprintf(c.Stdout, "The coordination service holds the closure of your account %s, which needs the approval of more of your devices. Run tilism account close --confirm-tenant %s on another of them within 5 minutes.\n", name, r.Tenant)
	default:
		_, _ = fmt.Fprintf(c.Stdout, "This device signed nothing, because closing your account %s needs no signature that its keys can give.\n", name)
	}
}

func newCloseDoc(r closure.Result, err error) closeDoc {
	doc := closeDoc{V: closeVersion, Tenant: r.Tenant, Head: closeHead{Version: r.Version, Hash: r.Hash}, Methods: []closeMethod{},
		Servers: r.Servers, Agents: r.Agents, Devices: r.Devices,
		Need:   closeNeed{Threshold: r.Threshold, SignedBy: nonNil(r.SignedBy), Met: r.Met},
		Signed: nonNil(r.Signed), Deleted: r.Deleted}
	if !r.CreatedAt.IsZero() {
		at := r.CreatedAt.UTC().Format(time.RFC3339)
		doc.CreatedAt = &at
	}
	for _, m := range r.Methods {
		doc.Methods = append(doc.Methods, closeMethod(m))
	}
	if r.Signs != "" {
		doc.Signs = &r.Signs
	}
	if r.Ended != nil {
		ended := newEndAccountDoc(r.Tenant, r.Ended)
		doc.Ended = &ended
	}
	if err != nil {
		stop := closeStopOf(err)
		doc.Stop = &stop
	}
	return doc
}
