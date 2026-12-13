package publish

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/canon"
	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/hostcert"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

// ErrOtherReportKey is a record of a host whose report key is not the one that the coordination service's key document
// names. The service refuses any change of the key of a listed host, so no document is signed for the record's key.
var ErrOtherReportKey = errors.New("publish: the service's key document of the host names another report key than this device's record")

// ErrFileBehindHead is a republish that policy.yaml would turn into a change of the policy: the file is not the published
// policy, and a republish signs the file as it stands.
var ErrFileBehindHead = errors.New("publish: policy.yaml is not the published policy")

// known is step 4 for a host that the head policy names, which no run installs or enrols again unless its add did not finish. It
// runs under the owner lock, and every route saves hosts.json only after its last check.
func (ad *addition) known(ctx context.Context, f followed) error {
	name := ad.a.Name
	if ad.a.Service != "" {
		return fmt.Errorf("%w: host %s. To enrol it under the new URL, run tlmaccess host remove %s and then %s --service URL, and to go on with this run, leave --service off",
			ErrServiceOfKnownHost, canon.Quote([]byte(name)), canon.ShellWord(name), ad.addAgain())
	}
	// The head already names the host as its CA, so --ca asks for nothing more. A CA key that the server offers now is never
	// taken here, because only ca host holds a new one to its report's age and the removal mark.
	if ad.a.CA && f.head.Doc().CAHost.Name == name {
		ad.a.CA = false
	}
	if ad.a.CA {
		return fmt.Errorf("%w: host %s. Run tlmaccess ca host %s to make it your routine CA, and leave --ca off host add", ErrCAOfKnownHost, canon.Quote([]byte(name)), canon.ShellWord(name))
	}
	record, held := f.store[name]
	if !held {
		return ad.pinKnown(ctx, f)
	}
	// A record never asks a person, because [hosts.Hosts.Decide] reaches its question only for a host with no record.
	pinned, err := f.store.Decide(name, ad.seen, nil)
	switch {
	case err != nil:
		return err
	case !record.PinsKey(ad.seen.Key):
		return fmt.Errorf("%w: host %s", ErrNotBuiltYet, canon.Quote([]byte(name)))
	}
	if err := ad.holdFileToHead(ctx, f, needsCert(pinned, record.HostCert)); err != nil {
		return err
	}
	ad.pinnedBy(pinned)
	changed := record.Pin != pinned
	record.Pin = pinned
	switch {
	case record.ReportKey == "":
		var reported bool
		if record, reported, err = ad.reportedAgain(ctx, f, record); err != nil {
			return err
		}
		changed = changed || reported
	case record.KeyDoc == nil:
		if record.KeyDoc, err = ad.keepKeyDoc(ctx, f, record); err != nil {
			return err
		}
		changed = true
	}
	if !changed {
		return ad.settled(record)
	}
	return ad.saveSettled(f, record)
}

// pinKnown is [addition.known] for a host that this device holds no record of, and it asks a person only once the head's
// certificate is known to be missing, because a person's answer is worth less than an admin's signature. A key that a
// --fingerprint or known_hosts vouches for passes over a certificate that [vouchedPassesOver] names, and a key that only a
// person's answer would pin is refused. A served key document that does not count ([uncounted]) gives way to a kept one that verifies
// under the head, and without one only a vouching pin is recorded.
func (ad *addition) pinKnown(ctx context.Context, f followed) error {
	name := ad.a.Name
	vouched, err := f.store.Decide(name, ad.seen, nil)
	if err != nil && !errors.Is(err, hosts.ErrNoTerminal) {
		return err
	}
	record, err := ad.p.PinFromHostCert(ctx, f.paths, f.service, f.s, f.read.Read, name, ad.seen.Key)
	switch {
	case err == nil:
		ad.pinnedBy(record.Pin)
		return ad.settled(record)
	case errors.Is(err, ErrNoGrants):
		return ad.enrolUnfinished(ctx, f, vouched, err)
	case vouched.VouchesAlone() && vouchedPassesOver(err):
	case !errors.Is(err, ErrNoHostCert):
		return err
	}
	pinned, err := f.store.Decide(name, ad.seen, ad.ask())
	if err != nil {
		return err
	}
	if err := ad.holdFileToHead(ctx, f, needsCert(pinned, "")); err != nil {
		return err
	}
	// The document that a `tlmaccess status` or a recovery kept for the host is the floor, so that the pin never lowers it.
	floor := f.s.HostKeyDocs[name]
	doc, kept, err := enrol.ReadKeyDoc(ctx, ad.keyDocRead(f, floor))
	if uncounted(err) {
		if held, heldErr := enrol.KeptDoc(ctx, enrol.KeptTrust{Verifier: f.verifier, Head: f.head.Doc()}, floor, name); heldErr == nil {
			doc, kept, err = held, floor, nil
		}
	}
	switch {
	case err == nil:
		record = keyDocRecord(ad.seen.Key, pinned, doc, kept)
	case pinned.VouchesAlone() && uncounted(err):
		record = unreportedRecord(ad.seen.Key, pinned, floor, ad.p.Admin.Now())
	default:
		return err
	}
	ad.pinnedBy(pinned)
	return ad.saveSettled(f, record)
}

// enrolUnfinished enrols again a host that the head names and for which the service holds no grants or key document
// ([enrol.ErrNoKeyDoc]), because its add did not finish. The key must vouch by its own check ([hosts.Pin.VouchesAlone]), or it
// is noGrants and refused before anything is installed. Otherwise a service that hides the document would have the owner sign
// a key document for whatever server answers.
func (ad *addition) enrolUnfinished(ctx context.Context, f followed, vouched hosts.Pin, noGrants error) error {
	switch _, _, err := enrol.ReadKeyDoc(ctx, ad.keyDocRead(f, nil)); {
	case err == nil:
		return noGrants
	case !errors.Is(err, enrol.ErrNoKeyDoc):
		return err
	case !vouched.VouchesAlone():
		return fmt.Errorf("%w, so its add did not finish. Only known_hosts or --fingerprint may vouch for the key of a host that the policy names, and nothing was installed. Read the fingerprint on the server's own terminal with %s, and run %s --fingerprint FP with it as FP",
			noGrants, hosts.KeyCommand, ad.a.Command())
	}
	// The publish republishes policy.yaml, so a file that lags a head that another device published would undo its changes.
	if err := ad.holdFileToHead(ctx, f, true); err != nil {
		return err
	}
	ad.unfinished = true
	return ad.anchorFor(ctx, f)
}

// vouchedPassesOver is whether err, a refusal of [Publisher.PinFromHostCert], says only that the head does not vouch for the
// host now: [ErrNoHeadReport], [hostcert.ErrCertSigner] or [uncounted]. A certificate that an admin key signed for another
// key, or a bad or malformed key document that an admin key signed, is never passed over.
func vouchedPassesOver(err error) bool {
	return errors.Is(err, ErrNoHeadReport) || errors.Is(err, hostcert.ErrCertSigner) || uncounted(err)
}

// uncounted is whether err says that the service holds no key document of the host that counts under the head. It is asked
// only once the service served the host's grants, so a document was stored, and a service that answers none holds one that
// stopped counting, as after a full recovery (spec/proto.md, `GetHostKey`, and spec/hostreport.md, rule 9).
func uncounted(err error) bool {
	return errors.Is(err, enrol.ErrKeyDocUncounted) || errors.Is(err, enrol.ErrNoKeyDoc)
}

// unreportedRecord is the record of a host whose pin vouches by its own check and whose key document a key that the head
// dropped signed: no report key, and a key document with only a floor. The floor is the later of now and kept's floor, so
// that no document from before the pin gives the record a report key.
func unreportedRecord(key ssh.PublicKey, pin hosts.Pin, kept *hosts.KeptKeyDoc, now time.Time) hosts.Host {
	floor := &hosts.KeptKeyDoc{Floor: uint64(now.Unix())} //nolint:gosec // G115: the clock is after 1970
	if kept != nil {
		floor.Floor, floor.RekeyedAfter = max(floor.Floor, kept.Floor), kept.RekeyedAfter
	}
	return hosts.Host{Key: keyLine(key), Pin: pin, KeyDoc: floor, EnrolledAt: now.Unix()}
}

// reportedAgain gives record, which holds no report key, the report key and key document that the service holds, only when
// that document counts under the head and its ts is above the record's floor, and reports whether it took them.
func (ad *addition) reportedAgain(ctx context.Context, f followed, record hosts.Host) (hosts.Host, bool, error) {
	_, kept, err := enrol.ReadKeyDoc(ctx, ad.keyDocRead(f, record.KeyDoc))
	switch {
	case err == nil:
		next, took := KeepInRecord(f.store, ad.a.Name, record, kept)
		return next, took, nil
	case errors.Is(err, enrol.ErrCallFailed):
		return record, false, err
	}
	return record, false, nil
}

// KeepInRecord gives record, the record of name in store, kept as its key document, and reports whether it changed. kept
// replaces a document only by a higher floor, and a record with no report key takes it only with the report key that kept
// names, when no other host of store holds that key.
func KeepInRecord(store hosts.Hosts, name string, record hosts.Host, kept *hosts.KeptKeyDoc) (hosts.Host, bool) {
	switch {
	case record.KeyDoc == nil || !newerKeyDoc(record.KeyDoc, kept):
		return record, false
	case record.ReportKey != "":
		record.KeyDoc = kept
		return record, true
	}
	doc, err := hostreport.DecodeKeyDoc([]byte(kept.Doc))
	if err != nil {
		return record, false
	}
	key, err := doc.PublicKey()
	if err != nil {
		return record, false
	}
	if holder, held, err := store.Holder(key); err != nil || (held && holder != name) {
		return record, false
	}
	record.ReportKey, record.KeyDoc = doc.Key, kept
	return record, true
}

// keyDocRead is what [enrol.ReadKeyDoc] reads the host's key document with, including the admin keys that this device's chain
// dropped, so that a document that 1 of them signed is told apart ([enrol.ErrKeyDocUncounted]).
func (ad *addition) keyDocRead(f followed, kept *hosts.KeptKeyDoc) enrol.KeyDocRead {
	return enrol.KeyDocRead{
		Service: f.service, Tenant: f.s.Tenant, Host: ad.a.Name, Read: f.read.Read, Verifier: f.verifier, Head: f.head.Doc(), Kept: kept,
		Dropped: f.s.DroppedAdminKeys(), Now: ad.p.Admin.Now(),
	}
}

// keepKeyDoc keeps the service's key document when it verifies under the head and names the record's report key, and replaces
// an unvouched one, one for another host, or none with a fresh one that the owner signs alone. A verified document for another
// report key is [ErrOtherReportKey], newer or older, because the service would refuse a document for the record's key. Any
// other read failure is returned.
func (ad *addition) keepKeyDoc(ctx context.Context, f followed, record hosts.Host) (*hosts.KeptKeyDoc, error) {
	doc, kept, err := enrol.ReadKeyDoc(ctx, ad.keyDocRead(f, nil))
	switch {
	case err == nil && names.SameKey(doc.Key, record.ReportKey):
		return kept, nil
	case err == nil:
		return nil, fmt.Errorf("%w: host %s, so nothing was signed. %s", ErrOtherReportKey, canon.Quote([]byte(ad.a.Name)), ad.otherKeyWayOut())
	case errors.Is(err, enrol.ErrNoKeyDoc) || errors.Is(err, enrol.ErrKeyDocUnverified) || errors.Is(err, enrol.ErrKeyDocScope):
		return ad.signKeyDoc(ctx, f, record)
	}
	return nil, err
}

func (ad *addition) otherKeyWayOut() string {
	return fmt.Sprintf("The service's document may be one that a lost key uploaded, and not another device's. To enrol the host under another key, run tlmaccess host remove %s and then %s. If the service then refuses the document as not newer, the server's report key is that of a retired document, which only a reinstall of the server replaces, or the service's floor for the host is at most %.0f minutes past the service's clock, which clears by waiting",
		canon.ShellWord(ad.a.Name), ad.addAgain(), hostreport.ClockWindow.Minutes())
}

// addAgain carries the target that this run reached the host at, because the remove takes the host out of policy.yaml and a
// host add without one is refused for lacking --target.
func (ad *addition) addAgain() string {
	target := "USER@HOST"
	if policydoc.ValidTarget(ad.target) {
		target = canon.ShellWord(ad.target)
	}
	return "tlmaccess host add " + canon.ShellWord(ad.a.Name) + " --target " + target
}

// signKeyDoc has the owner sign a new key document for the record's report key, alone and in 1 approval, and uploads it. The
// document is kept only when [enrol.UploadKeyDoc] returns a record for it, so a refused upload leaves hosts.json as it was. A
// refusal as not newer ([hostreport.ErrNotNewer]) or for another key of a listed host names the way out
// ([addition.otherKeyWayOut]).
func (ad *addition) signKeyDoc(ctx context.Context, f followed, record hosts.Host) (*hosts.KeptKeyDoc, error) {
	reportKey, err := names.KeyLine(record.ReportKey)
	if err != nil {
		return nil, fmt.Errorf("the report key of host %s: %w", canon.Quote([]byte(ad.a.Name)), err)
	}
	now := ad.p.Admin.Now()
	doc, err := hostcert.NewKeyDoc(f.s.Tenant, ad.a.Name, reportKey, now)
	if err != nil {
		return nil, err
	}
	g, err := ad.p.Admin.SigningGate(ctx, *f.s)
	if err != nil {
		return nil, err
	}
	say(ad.p.Admin.Err, "%s\n", g.Asking("your confirmation of "+ad.a.Name+"'s key"))
	sig, err := signKeyDocAlone(g, doc)
	if err != nil {
		return nil, fmt.Errorf("signing the key document of host %s: %w", canon.Quote([]byte(ad.a.Name)), err)
	}
	kept, err := enrol.UploadKeyDoc(ctx, f.read.Call, f.service, f.s.Tenant, enrol.KeptTrust{Verifier: f.verifier, Head: f.head.Doc()}, nil, doc, sig, now)
	ad.p.noteKeyDocAnswer(f.paths, f.s, ad.a.Name, err)
	if errors.Is(err, hostreport.ErrNotNewer) {
		return nil, fmt.Errorf("%w. %s", err, ad.otherKeyWayOut())
	}
	return kept, err
}

// signKeyDocAlone signs a host key document that no publish carries through [gate.Gate.Register], which holds it to the
// baseline of a published policy, so that no key document is signed for an account that has none.
func signKeyDocAlone(g *gate.Gate, doc []byte) ([]byte, error) {
	if err := g.Register(hostreport.NamespaceHostKey, doc); err != nil {
		return nil, err
	}
	return sshsig.Sign(g, hostreport.NamespaceHostKey, doc)
}

// saveSettled saves record as the host's, after the last check of its route. The record keeps the host's key document from
// then on, so the state drops the one kept beside hosts.json ([keys.State.HostKeyDocs]).
func (ad *addition) saveSettled(f followed, record hosts.Host) error {
	f.store[ad.a.Name] = record
	if err := hosts.Save(f.paths.Owner, f.store); err != nil {
		return err
	}
	dropped := f.s.DropHostKeyDoc(ad.a.Name)
	if err := ad.p.saveKeyDocDrop(f.paths, *f.s, dropped); err != nil {
		return err
	}
	return ad.settled(record)
}

// needsCert is whether a host gets a republish: the pin vouches for the key and nothing holds a certificate for it, which
// only a publish can sign.
func needsCert(pin hosts.Pin, cert string) bool { return pin.Vouches() && cert == "" }

// holdFileToHead refuses a run that republishes, before anything is saved or signed, unless this device's policy.yaml
// compiles to the head's own policy. A file that lags the head would sign a policy that reverts another device's changes,
// with only the owner's reading of the diff as a guard.
func (ad *addition) holdFileToHead(ctx context.Context, f followed, republishes bool) error {
	if !republishes {
		return nil
	}
	var findings bytes.Buffer
	quiet := ad.p
	quiet.Admin.Out = &findings
	out, err := quiet.compileFile(f.paths, func(servers []string) (policy.Sources, map[string]policy.Head, error) {
		src, err := quiet.nextSources(ctx, f.service, *f.s, f.read.Read, f.head, len(servers), nil, false)
		return src, nil, err
	})
	if errors.Is(err, policy.ErrRefused) {
		say(ad.p.Admin.Out, "%s", findings.String())
	}
	if err != nil {
		return err
	}
	switch same, err := policy.Unchanged(f.head.Doc(), out.Doc); {
	case err != nil:
		return err
	case !same:
		return fmt.Errorf("%w (version %d): the new version that host add publishes for host %s would sign the file as it is, so nothing was signed. Bring %s up to the published policy, or run tlmaccess publish, and then run %s again",
			ErrFileBehindHead, f.head.Doc().Version, canon.Quote([]byte(ad.a.Name)), policy.FileName, ad.a.Command())
	}
	return nil
}

func (ad *addition) settled(record hosts.Host) error {
	ad.republish, ad.unreported = needsCert(record.Pin, record.HostCert), record.ReportKey == ""
	return nil
}

func (ad *addition) finishKnown(ctx context.Context) error {
	name := ad.a.Name
	if ad.republish {
		say(ad.p.Admin.Out, "%s's pin vouches for its key, so a new version of the policy sends its host certificate, which asks you to confirm it.\n", name)
		republish := ad.p
		republish.Republish, republish.onlyHead = true, ad.head
		if err := republish.Publish(ctx); err != nil {
			return err
		}
	}
	say(ad.p.Admin.Out, "%s is enrolled: pin %s %s.\n", name, ad.pinned, ssh.FingerprintSHA256(ad.seen.Key))
	if !ad.pinned.Vouches() {
		say(ad.p.Admin.Out, "Its key is not confirmed. %s.\n", ad.unconfirmed())
	}
	if ad.unreported {
		say(ad.p.Admin.Out, "%s.\n", ad.noReportKey())
	}
	return nil
}

func (ad *addition) noReportKey() string {
	return fmt.Sprintf("Its key document was signed by a key that the policy dropped, so tlmaccess status and tlmaccess host push can't check what it applied. The next tlmaccess status or %s takes its report key once the service holds a newer document that an admin key signed, and tlmaccess host remove %s and then %s enrols it with a new one",
		ad.a.Command(), canon.ShellWord(ad.a.Name), ad.addAgain())
}

func (ad *addition) unconfirmed() string {
	fingerprint := ssh.FingerprintSHA256(ad.seen.Key)
	return fmt.Sprintf("Nothing verified that %s is the server's key. Check it on the server with %s, and if it prints the same, run %s --fingerprint %s to confirm it",
		fingerprint, hosts.KeyCommand, ad.a.Command(), fingerprint)
}
