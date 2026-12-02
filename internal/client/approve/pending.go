package approve

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"time"

	"github.com/tilism-labs/tilism-access/internal/approvaljournal"
	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/coordinator"
	"github.com/tilism-labs/tilism-access/internal/client/jsondoc"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/client/ownerchange"
	"github.com/tilism-labs/tilism-access/internal/client/policy"
	"github.com/tilism-labs/tilism-access/internal/client/publish"
	"github.com/tilism-labs/tilism-access/internal/sigdoc"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	// jsonVersion is the `v` of `pending --json`. A change to a key, a type or a meaning of it is the next version.
	jsonVersion     = 2
	kindRequest     = "request"
	kindOwnerChange = "owner-change"
	stopRemoved     = "removed"
)

// Pending is `tilism pending`. A request is shown only when an agent of the followed head signed it and its ts is inside the stored window, and one with a signed line in the journal is never offered for
// `approve` or `deny` again. No lock is held across a call to the service, and with a.JSON the rows are printed in 1 write, so any error leaves Admin.Out empty.
func (a Approver) Pending(ctx context.Context) error {
	var (
		sess    session
		journal journalRead
		record  ownerchange.Record
		kept    *changes.Change
	)
	snap, err := a.Admin.TakeSnapshot(ctx, func(paths localstate.Paths, s keys.State) (err error) {
		if sess, err = a.openPublished(ctx, paths, &s); err != nil {
			return err
		}
		if journal, err = a.readJournal(paths); err != nil {
			return err
		}
		if record, err = ownerchange.LoadRecord(paths.Owner); err != nil {
			return err
		}
		if !a.JSON {
			kept, err = readHeld(ctx, paths)
		}
		return err
	})
	if err != nil {
		return err
	}
	s, unsent := &snap.State, journal.unsent
	followed, err := a.publisher().FollowToRead(ctx, snap.Paths, sess.service, s, sess.read)
	if err != nil {
		return a.ended(unsent, uncounted(kept, "the head could not be read"), err)
	}
	head, v := followed.Head(), followed.Verifier()
	held, err := a.heldLine(ctx, v, head, kept)
	if err != nil {
		return a.ended(unsent, held, err)
	}
	resp, err := coordinator.ListRequests(ctx, sess.service, s.Tenant, sess.read, nil)
	if err != nil {
		return a.ended(unsent, held, fmt.Errorf("the pending requests could not be read: %w", err))
	}
	var rows []row
	var waiting []ownerchange.Change
	var asked []shownChange
	for i, listed := range resp.GetRequests() {
		if change := listed.GetOwnerChange(); change != nil {
			if c, ok := a.ownerChange(i+1, change); ok && !record.Ended(c.ID) {
				waiting = append(waiting, c)
				asked = append(asked, shownOf(c, head.Doc()))
			}
			continue
		}
		r, err := a.classify(ctx, v, head.Doc(), s.Tenant, i+1, "", listed.GetAccess().GetRequest(), journal.fate)
		if err != nil {
			return a.ended(unsent, held, err)
		}
		if r.id != "" && slices.ContainsFunc(rows, func(earlier row) bool { return earlier.id == r.id }) {
			return a.ended(unsent, held, repeatedID(r.id))
		}
		rows = append(rows, r)
	}
	more := resp.GetNext() != ""
	// readAt is both the document's read_at and the HeldAt that the record keeps, so that they are 1 time.
	readAt := a.Admin.Now()
	updated := record.Update(waiting, head.Doc(), more, readAt, func(due []ownerchange.Seen) map[string]ownerchange.Ended {
		return a.decide(ctx, sess, s.Tenant, head, readAt, due)
	})
	err = snap.Keep(ctx, func() error {
		if err := a.publisher().KeepRead(ctx, snap.Paths, s, followed); err != nil {
			return err
		}
		return updated.Save(snap.Paths.Owner)
	})
	// An end that was not saved is not printed, because the next read decides it again.
	switch {
	case keys.SayDropped(a.Admin.Err, "pending", "the head that it followed and the owner changes that it decided", err):
	case err != nil:
		return err
	default:
		record = updated
	}
	if a.JSON {
		l := newListing(readAt, rows, asked, unsent, more)
		for _, e := range record.Answered() {
			l.Answered = append(l.Answered, answerOf(e))
		}
		return jsondoc.Write(a.Admin.Out, l)
	}
	a.listPending(rows, asked, unsent, held, more)
	return nil
}

type journalRead struct {
	unsent []approvaljournal.Signed
	fate   func(id string) fate
}

// readJournal reads the approvals journal under the caller's hold of the locks ([keys.Admin.TakeSnapshot]), because
// [approvaljournal.Open] rewrites the file, which an `approve` that holds the locks appends to.
func (a Approver) readJournal(paths localstate.Paths) (journalRead, error) {
	j, err := approvaljournal.Open(filepath.Join(paths.Owner, localstate.ApprovalJournalFile), a.Admin.Now())
	if err != nil {
		return journalRead{}, err
	}
	defer func() { _ = j.Close() }()
	unsent := j.Pending(a.Admin.Now())
	return journalRead{unsent: unsent, fate: journaled(j, unsent)}, nil
}

// PendingNoFollow is `tilism pending --json --request ID --no-follow`, for a process such as the app's push extension that may be
// ended at any point. It judges request id under the head that this device stored, asks the service only with GetRequest, with no
// lock held, and rewrites no file but the journal. A request that is unknown, not pending or another ID than the one asked is the
// empty document.
func (a Approver) PendingNoFollow(ctx context.Context, id string) error {
	var local noFollowLocal
	snap, err := a.Admin.TakeSnapshot(ctx, func(paths localstate.Paths, s keys.State) (err error) {
		local, err = a.readNoFollowLocal(ctx, paths, s)
		return err
	})
	if err != nil {
		return err
	}
	tenant, sess, v, journal := snap.State.Tenant, local.sess, local.v, local.journal
	got, ok, err := coordinator.GetRequest(ctx, sess.service, tenant, sess.read, id)
	switch {
	case coordinator.Unimplemented(err):
		return fmt.Errorf("the coordination service gives no single request, and reading the listing is what this path avoids: %w", err)
	case err != nil:
		return fmt.Errorf("the request could not be read: %w", err)
	}
	var rows []row
	if ok && got.GetState() == ownerv1.RequestState_REQUEST_STATE_PENDING {
		switch r, err := a.classify(ctx, v, local.head.Doc(), tenant, 1, id, got.GetRequest(), journal.fate); {
		case errors.Is(err, ErrNotFound):
		case err != nil:
			return err
		default:
			rows = append(rows, r)
		}
	}
	return jsondoc.Write(a.Admin.Out, newListing(a.Admin.Now(), rows, nil, journal.unsent, false))
}

type noFollowLocal struct {
	sess    session
	v       sigdoc.Verifier
	head    policydoc.Parsed
	journal journalRead
}

// readNoFollowLocal is the snapshot's read of [Approver.PendingNoFollow], in the order of the refusals that [Approver.Pending]
// makes before its first call. It asks the network nothing.
func (a Approver) readNoFollowLocal(ctx context.Context, paths localstate.Paths, s keys.State) (noFollowLocal, error) {
	sess, err := a.openPublished(ctx, paths, &s)
	if err != nil {
		return noFollowLocal{}, err
	}
	v, err := a.publisher().OpenVerifier(ctx, paths)
	if err != nil {
		return noFollowLocal{}, err
	}
	head, err := publish.Publisher{Admin: a.Admin, Verifier: v}.StateHead(ctx, paths, s)
	if err != nil {
		return noFollowLocal{}, err
	}
	journal, err := a.readJournal(paths)
	if err != nil {
		return noFollowLocal{}, err
	}
	return noFollowLocal{sess: sess, v: v, head: head, journal: journal}, nil
}

// readHeld is the change that this device holds, or nil when it holds none. A file that can't be read is an error, because
// the listing would otherwise say that nothing waits.
func readHeld(ctx context.Context, paths localstate.Paths) (*changes.Change, error) {
	kept, err := changes.Read(ctx, filepath.Join(paths.Owner, localstate.PendingPublishFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("the change that this device holds can't be read: %w", err)
	}
	return &kept, nil
}

// heldLine is what the text form says of kept, the change that this device holds. The count of keys it still needs comes only
// from [changes.Verify] under head, so that a number is never printed for a signature that was not read, and a verifier that
// could not run ends the listing.
func (a Approver) heldLine(ctx context.Context, v sigdoc.Verifier, head policydoc.Parsed, kept *changes.Change) (string, error) {
	if kept == nil {
		return "", nil
	}
	verified, err := changes.Verify(ctx, v, head, *kept, a.Admin.Now())
	switch {
	case errors.Is(err, sshsig.ErrCannotVerify):
		return uncounted(kept, "ssh-keygen could not be run"), fmt.Errorf("the change that this device holds could not be verified: %w", err)
	case err != nil:
		return fmt.Sprintf("%s can't be completed, because %s. Run tilism change cancel %s to drop it", kept.ID(), policy.Verbatim(err.Error()), kept.ID()), nil
	}
	name := fmt.Sprintf("%s (version %d)", kept.ID(), verified.Doc.Version)
	switch missing, short := changes.Lacking(head.Doc(), verified.Doc, len(kept.Grants), verified.Signers, verified.Policy); {
	case missing > 0:
		return fmt.Sprintf("%s waits for %d more of your admin keys", name, missing), nil
	case short != nil:
		return fmt.Sprintf("%s %s", name, changes.Awaits(head.Doc(), verified.Doc, short)), nil
	}
	return name + " has every signature that it needs, and is not sent yet", nil
}

// ended prints, in the text form only, what this device knows without the service, the unsent certificates and the held
// change, and then returns err in either form. The JSON form prints nothing, except for a removal, which [Approver.removed]
// ends.
func (a Approver) ended(unsent []approvaljournal.Signed, held string, err error) error {
	if coordinator.Removed(err) {
		return a.removed()
	}
	if !a.JSON {
		a.listLocal(unsent, held)
	}
	return err
}

// removed ends a listing whose read token the service refused as a removed device's. The device can't check that, so it erases
// nothing and leaves out what it holds locally. Both forms return [coordinator.ErrRemoved], which is exit 1.
func (a Approver) removed() error {
	if a.JSON {
		stop := stopRemoved
		doc := newListing(a.Admin.Now(), nil, nil, nil, false)
		doc.Stop = &stop
		if err := jsondoc.Write(a.Admin.Out, doc); err != nil {
			return err
		}
	}
	return coordinator.ErrRemoved
}

func journaled(j *approvaljournal.Journal, unsent []approvaljournal.Signed) func(id string) fate {
	return func(id string) fate {
		switch {
		case slices.ContainsFunc(unsent, func(c approvaljournal.Signed) bool { return c.ID == id }):
			return signedUnsent
		case j.Signed(id):
			return signedSent
		}
		return notSigned
	}
}

// fate is what the journal says of a request that verified: never signed, signed and not sent, or signed and sent. The journal is the 1
// owner of "this device signed it" ([approvaljournal.Journal.Signed]).
type fate int

const (
	notSigned fate = iota
	signedUnsent
	signedSent
)

type row struct {
	n    int
	id   string
	req  *shownRequest
	why  notShown
	fate fate
}

// repeatedID refuses a page that holds 2 requests that agents signed under id. No document of such a page is shown or signed,
// because which of the 2 an approval would pick is the service's choice, not the agent's.
func repeatedID(id string) error {
	return fmt.Errorf("the coordination service lists %s twice in 1 page, and a request ID names 1 request, so nothing of the page is shown or signed", FormatID(id))
}

// Every text value of shownRequest is quoted by [policy.Verbatim], once, here. The fields are listed one by one so that the CI
// token, the tenant and the coordinator's state can't reach the JSON.
type shownRequest struct {
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	Agent       string `json:"agent"`
	Account     string `json:"account"`
	Host        string `json:"host"`
	ReachesRoot bool   `json:"reaches_root"`
	TTL         uint64 `json:"ttl_s"`
	AskedAt     string `json:"asked_at"`
	Command     string `json:"command,omitempty"`
	Reason      string `json:"reason"`
}

// notShown is why a listed document shows no field: the words of the listing and the code of the JSON, held together so that
// the 2 forms can't name different reasons.
type notShown struct {
	text string
	code string
}

func noAgent() notShown {
	return notShown{text: "no agent of your policy signed it", code: "no-agent"}
}

func outsideWindow() notShown {
	return notShown{text: "it is outside the 900-second window of a request", code: "outside-window"}
}

// classify is the one place that decides what a listed document may show: one that no agent of d signed for tenant, or whose ts
// is outside the stored window, has no request in its row, not even its ID. When only is set, the IDs are compared right after
// the verification and before the window check, so that no field of a substituted request is read, and the result is
// [ErrNotFound].
func (a Approver) classify(ctx context.Context, v sigdoc.Verifier, d policydoc.Doc, tenant string, n int, only string, doc *commonv1.Signed, journal func(id string) fate) (row, error) {
	req, err := agentdoc.VerifyByAnyAgent(ctx, v, d, tenant, doc.GetPayload(), doc.GetSig())
	switch {
	case errors.Is(err, agentdoc.ErrNoAgent):
		return row{n: n, why: noAgent()}, nil
	case err != nil:
		return row{}, fmt.Errorf("a request could not be verified: %w", err)
	case only != "" && req.ID != only:
		return row{}, ErrNotFound
	case agentdoc.CheckStoredWindow(req.TS, a.Admin.Now()) != nil:
		//nolint:nilerr // the window's refusal is the row's reason, and carries the ts, which is a field
		return row{n: n, id: req.ID, why: outsideWindow()}, nil
	}
	q := policy.Verbatim
	shown := shownRequest{
		Kind: kindRequest, ID: idPrefix + req.ID, Agent: q(req.Agent), Account: q(req.Account), Host: q(req.Host),
		ReachesRoot: d.ReachesRoot(req.Host, req.Account), TTL: req.TTL, AskedAt: at(req.TS), Reason: q(req.Reason),
	}
	if req.Command != "" {
		shown.Command = q(req.Command)
	}
	return row{n: n, id: req.ID, req: &shown, fate: journal(req.ID)}, nil
}

func (r row) text() string {
	if r.req == nil {
		return fmt.Sprintf("  not shown: document %d of the listing, because %s\n", r.n, r.why.text)
	}
	s := r.req
	if r.fate == signedSent {
		return fmt.Sprintf("  %s was signed and sent from this device, and the coordination service still lists it\n", s.ID)
	}
	line := fmt.Sprintf("  %s  the agent %s asks to log in as %s on %s for %d seconds, asked at %s\n", s.ID, s.Agent, s.Account, s.Host, s.TTL, s.AskedAt)
	if s.ReachesRoot {
		line += "    root     this login reaches root on the server\n"
	}
	if s.Command != "" {
		line += fmt.Sprintf("    command  %s\n", s.Command)
	}
	return line + fmt.Sprintf("    reason   %s\n", s.Reason)
}

// A request that this device signed and has not sent is listed among the certificates, not the requests, so that it is
// offered once, with the command that sends it.
func (a Approver) listPending(rows []row, asked []shownChange, unsent []approvaljournal.Signed, held string, more bool) {
	w := a.Admin.Out
	var offered, sent []row
	for _, r := range rows {
		switch r.fate {
		case notSigned:
			offered = append(offered, r)
		case signedSent:
			sent = append(sent, r)
		case signedUnsent:
		}
	}
	if len(offered) == 0 && len(asked) == 0 && len(unsent) == 0 && held == "" {
		say(w, "Nothing waits for you.\n")
	}
	if len(offered) > 0 {
		say(w, "Requests that wait for you (tilism approve r-… or tilism deny r-…):\n")
	}
	for _, r := range offered {
		say(w, "%s", r.text())
	}
	if len(asked) > 0 {
		say(w, "Changes that a Console session asked for (tilism approve o-… --json or tilism deny o-… --json):\n")
	}
	for _, c := range asked {
		say(w, "%s", c.text())
	}
	if more {
		say(w, "  The coordination service lists more requests than this page holds.\n")
	}
	if len(sent) > 0 {
		say(w, "Requests that this device answered already:\n")
	}
	for _, r := range sent {
		say(w, "%s", r.text())
	}
	a.listLocal(unsent, held)
}

func (a Approver) listLocal(unsent []approvaljournal.Signed, held string) {
	w := a.Admin.Out
	if len(unsent) > 0 {
		say(w, "Certificates that this device signed and did not send:\n")
	}
	for _, c := range unsent {
		say(w, "  %s%s  tilism approve %s%s sends it\n", idPrefix, c.ID, idPrefix, c.ID)
	}
	if held != "" {
		say(w, "The change that this device holds:\n  %s\n", held)
	}
}

func uncounted(kept *changes.Change, because string) string {
	if kept == nil {
		return ""
	}
	return fmt.Sprintf("%s: its signatures could not be counted, because %s", kept.ID(), because)
}

// listing is the document that `pending --json` prints, with lists never nil so that an empty one is `[]`. Waiting holds a
// [shownRequest] or a [shownChange], by its kind.
type listing struct {
	V        int          `json:"v"`
	ReadAt   string       `json:"read_at"`
	Waiting  []any        `json:"waiting"`
	NotShown []hiddenDoc  `json:"not_shown"`
	Unsent   []unsentCert `json:"unsent"`
	// Answered is the owner changes that this device saw waiting and that ended, and `[]` in the no-follow form, which lists no
	// owner change.
	Answered []shownAnswer `json:"answered"`
	More     bool          `json:"more"`
	Stop     *string       `json:"stop"`
}

type hiddenDoc struct {
	N   int    `json:"n"`
	Why string `json:"why"`
}

type unsentCert struct {
	ID string `json:"id"`
}

// `waiting` holds only what waits for the owner, so a request that this device signed is not in it: an unsent one is in
// `unsent`, and a sent one is nowhere.
func newListing(now time.Time, rows []row, asked []shownChange, unsent []approvaljournal.Signed, more bool) listing {
	l := listing{
		V: jsonVersion, ReadAt: jsondoc.Time(now), Waiting: []any{}, NotShown: []hiddenDoc{}, Unsent: []unsentCert{}, Answered: []shownAnswer{},
		More: more,
	}
	for _, r := range rows {
		switch {
		case r.req == nil:
			l.NotShown = append(l.NotShown, hiddenDoc{N: r.n, Why: r.why.code})
		case r.fate == notSigned:
			l.Waiting = append(l.Waiting, *r.req)
		}
	}
	for _, c := range asked {
		l.Waiting = append(l.Waiting, c)
	}
	for _, c := range unsent {
		l.Unsent = append(l.Unsent, unsentCert{ID: idPrefix + c.ID})
	}
	return l
}
