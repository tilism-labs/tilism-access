package apply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/tilism-labs/tilism-access/internal/host/hostspool"
	"github.com/tilism-labs/tilism-access/internal/host/spool"
	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/internal/host/verify"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (r *rig) push(envs ...wire.Envelope) (hostspool.Pulled, Report, error) {
	r.t.Helper()
	return r.pushTo(newInbox(r.t), envs...)
}

func (r *rig) pushTo(b *inbox, envs ...wire.Envelope) (hostspool.Pulled, Report, error) {
	r.t.Helper()
	p := r.pipeline()
	tr, err := hostspool.Open(b.base, b.l, build, verify.New(r.verifier, p.cfg.Store))
	must(r.t, err)
	defer tr.Close()
	rep, err := p.Run(r.t.Context(), Trigger{Inbox: &Inbox{From: tr, Pushed: &spool.Result{Items: envs}}}, nil)
	return rep.Pulled, rep, err
}

func envelopeOf(k wire.Kind, s verify.Signed) wire.Envelope {
	return wire.Envelope{Build: "the owner's build", Kind: k, Object: s.Raw, Sigs: s.Sigs}
}

func resigned(t testing.TB, s verify.Signed, k ssh.Signer) verify.Signed {
	t.Helper()
	sig, err := sshsig.Sign(k, bundle.NamespaceGrants, s.Raw)
	must(t, err)
	return verify.Signed{Raw: s.Raw, Sigs: [][]byte{sig}}
}

func (r *rig) recordCount() int {
	r.t.Helper()
	n := 0
	for _, err := range r.store().Records(r.t.Context()) {
		must(r.t, err)
		n++
	}
	return n
}

func TestAPushIsJudgedByTheInboxStagesAndCountsAsNoSync(t *testing.T) {
	for _, c := range []struct {
		name     string
		prepare  func(*rig, docs)
		push     func(*rig, docs, verify.Signed) []wire.Envelope
		applied  func(docs) string
		grants   hostspool.Tally
		records  int
		refusals int
	}{
		{name: "a first document lands on a host that has applied none",
			push: func(_ *rig, d docs, _ verify.Signed) []wire.Envelope {
				return []wire.Envelope{envelopeOf(wire.KindGrants, d.first)}
			},
			applied: func(d docs) string { return hash(d.first) }, grants: hostspool.Tally{verify.Accepted: 1}},
		{name: "a record lands on an applied host beside a document with a bad signature",
			prepare: func(r *rig, d docs) { _, _, err := r.apply(Options{}, d.first); must(r.t, err) },
			push: func(_ *rig, d docs, rec verify.Signed) []wire.Envelope {
				bad := d.wider
				bad.Sigs = [][]byte{[]byte("not a signature")}
				return []wire.Envelope{envelopeOf(wire.KindGrants, bad), envelopeOf(wire.KindRevocation, rec)}
			},
			applied: func(d docs) string { return hash(d.first) }, grants: hostspool.Tally{verify.Refused: 1}, records: 1, refusals: 1},
		{name: "a document that only a key outside the owner's signed is deferred and not applied (bundle.md, step 1)",
			prepare: func(r *rig, d docs) { _, _, err := r.apply(Options{}, d.first); must(r.t, err) },
			push: func(r *rig, d docs, _ verify.Signed) []wire.Envelope {
				return []wire.Envelope{envelopeOf(wire.KindGrants, resigned(r.t, d.wider, signer(r.t, "stranger")))}
			},
			applied: func(d docs) string { return hash(d.first) }, grants: hostspool.Tally{verify.Deferred: 1}},
		{name: "a document of another server is refused by the chain check that a delivery gets",
			prepare: func(r *rig, d docs) { _, _, err := r.apply(Options{}, d.first); must(r.t, err) },
			push: func(r *rig, d docs, _ verify.Signed) []wire.Envelope {
				other := r.doc(2, hash(d.first), func(g *bundle.Grants) { g.Server = "s2" }, "ops", "dev", "qa")
				return []wire.Envelope{envelopeOf(wire.KindGrants, other)}
			},
			applied: func(d docs) string { return hash(d.first) }, grants: hostspool.Tally{verify.Refused: 1}, refusals: 1},
		{name: "a replay of an older document does not move the host back",
			prepare: func(r *rig, d docs) { _, _, err := r.apply(Options{}, d.first, d.wider); must(r.t, err) },
			push: func(_ *rig, d docs, _ verify.Signed) []wire.Envelope {
				return []wire.Envelope{envelopeOf(wire.KindGrants, d.first)}
			},
			applied: func(d docs) string { return hash(d.wider) }, grants: hostspool.Tally{verify.Stale: 1}},
		{name: "a rolled-back host keeps the record and defers the document",
			prepare: func(r *rig, d docs) {
				_, _, err := r.apply(Options{}, d.first)
				must(r.t, err)
				_, err = r.pipeline().Run(r.t.Context(), Trigger{RollBack: true}, nil)
				must(r.t, err)
			},
			push: func(_ *rig, d docs, rec verify.Signed) []wire.Envelope {
				return []wire.Envelope{envelopeOf(wire.KindGrants, d.wider), envelopeOf(wire.KindRevocation, rec)}
			},
			applied: func(d docs) string { return hash(d.first) }, grants: hostspool.Tally{verify.Deferred: 1}, records: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			if c.prepare != nil {
				c.prepare(r, d)
			}
			revoked := signer(t, "revoked").PublicKey()
			rec := r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
			pulled, rep, err := r.push(c.push(r, d, rec)...)
			if err != nil || r.appliedHash() != c.applied(d) || r.recordCount() != c.records || len(pulled.Refusals) != c.refusals {
				t.Errorf("after the push: %v, applied %s, %d records kept, %d refusals; want %s, %d and %d",
					err, r.appliedHash(), r.recordCount(), len(pulled.Refusals), c.applied(d), c.records, c.refusals)
			}
			for outcome, n := range c.grants {
				if pulled.Grants[outcome] != n {
					t.Errorf("the documents came to %v; want %v", pulled.Grants, c.grants)
				}
			}
			if c.records > 0 && (pulled.Records[verify.Accepted] != 1 || (!r.listed(revoked) && !rep.RolledBack)) {
				t.Errorf("the records came to %v and the key is listed %v; want 1 accepted and, unless rolled back, the key revoked", pulled.Records, r.listed(revoked))
			}
			if _, synced, err := r.store().LastVerifiedSync(t.Context()); err != nil || synced {
				t.Errorf("the push counted as a sync (%v, %v); want no last verified sync", synced, err)
			}
			if _, proved, err := r.store().SyncProofTS(t.Context()); err != nil || proved {
				t.Errorf("the push left a proof ts (%v, %v); want none", proved, err)
			}
		})
	}
}

func TestAPushedRecordWhoseRenderFailsCountsAsFailed(t *testing.T) {
	r := newRig(t)
	r.enrol()
	d := r.docs()
	_, _, err := r.apply(Options{}, d.first)
	must(t, err)
	revoked := signer(t, "revoked").PublicKey()
	rec := r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
	r.fail = "file-written"
	pulled, rep, err := r.push(envelopeOf(wire.KindRevocation, rec))
	if !errors.Is(err, errFailed) || pulled.Records[hostspool.Failed] != 1 || pulled.Records[verify.Accepted] != 0 || rep.Kept != 1 {
		t.Errorf("a push whose render fails: %v, records %v, kept %d; want its error, 1 failed record and 1 kept", err, pulled.Records, rep.Kept)
	}
}

func TestAPushedRecordThatNeverWentLiveCountsAsFailed(t *testing.T) {
	for _, c := range []struct {
		name    string
		prepare func(*rig, docs)
		danger  string
		fails   string
	}{
		{name: "a render that fails while the rollback is pending", fails: "file-written", prepare: func(r *rig, _ docs) {
			r.reloads = []error{errSshd}
			rep, err := r.pipeline().Run(r.t.Context(), Trigger{RollBack: true}, nil)
			if !errors.Is(err, errSshd) || !rep.RollBackPending {
				r.t.Fatalf("the rollback: %v, pending %v; want its reload to fail and the rollback pending", err, rep.RollBackPending)
			}
			r.reloads = []error{errSshd}
		}},
		{name: "a live generation of another document", danger: "does not render the applied document", prepare: func(r *rig, d docs) {
			p := r.pipeline()
			_, err := p.Run(r.t.Context(), Trigger{}, func(ctx context.Context) error {
				doc, _, err := p.cfg.Store.Applied(ctx)
				must(r.t, err)
				in, err := p.inputOf(ctx, doc)
				must(r.t, err)
				_, err = p.cfg.Publisher.Publish(ctx, "other", hash(d.wider), in)
				return err
			})
			must(r.t, err)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			d := r.docs()
			_, _, err := r.apply(Options{}, d.first)
			must(t, err)
			c.prepare(r, d)
			revoked := signer(t, "revoked").PublicKey()
			rec := r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, r.admin)
			r.fail = c.fails
			pulled, rep, _ := r.push(envelopeOf(wire.KindRevocation, rec))
			said := c.danger == "" || slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, c.danger) })
			if pulled.Records[hostspool.Failed] != 1 || pulled.Records[verify.Accepted] != 0 || !said || r.listed(revoked) {
				t.Errorf("the push of a record that never went live: records %v, a danger line with %q: %v, revoked listed %v; want 1 failed and the key not listed",
					pulled.Records, c.danger, said, r.listed(revoked))
			}
		})
	}
}

func (b *inbox) outboxCopies() []wire.Envelope {
	b.t.Helper()
	entries, err := os.ReadDir(filepath.Join(b.base, "outbox", spool.RecordsDir))
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
		return nil
	}
	must(b.t, err)
	copies := make([]wire.Envelope, len(entries))
	for i := range entries {
		raw, err := os.ReadFile(filepath.Join(b.base, "outbox", spool.RecordsDir, fmt.Sprintf("%d.pending", i+1)))
		must(b.t, err)
		copies[i], err = wire.Parse(raw)
		must(b.t, err)
	}
	return copies
}

func TestAPushedRecordIsCopiedForSyncOnlyWhenKeptAndBeforeItIsKept(t *testing.T) {
	for _, c := range []struct {
		name     string
		stranger bool
		bySync   bool
		noDir    bool
		keepFail bool
		copies   int
		kept     int
		failed   int
		danger   string
	}{
		{name: "a kept record is copied whole", copies: 1, kept: 1},
		{name: "a record that fails its signature is not copied", stranger: true},
		{name: "a record that sync delivered is not copied", bySync: true, kept: 1},
		{name: "a copy that cannot be written leaves the record kept, and is danger", noDir: true, kept: 1, failed: 1, danger: "not queued"},
		{name: "a record that cannot be kept was copied first", keepFail: true, copies: 1, failed: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.enrol()
			_, _, err := r.apply(Options{}, r.docs().first)
			must(t, err)
			revoked := signer(t, "revoked").PublicKey()
			by := r.admin
			if c.stranger {
				by = signer(t, "stranger")
			}
			rec := r.record(bundle.KindRevokeOwner, bundle.Revocation{TS: 1, Add: bundle.NewList(bundle.Target{Key: line(revoked)})}, by)
			b := newInbox(t)
			if c.noDir {
				must(t, os.WriteFile(filepath.Join(b.base, "outbox", spool.RecordsDir), nil, 0o600))
			}
			if c.keepFail {
				r.writeFail = func(path string) error {
					if filepath.Base(filepath.Dir(path)) == "records" {
						return errFailed
					}
					return nil
				}
			}
			var pulled hostspool.Pulled
			var rep Report
			if c.bySync {
				b.put(wire.KindRevocation, rec)
				pulled, rep, err = r.walk(b)
			} else {
				pulled, rep, err = r.pushTo(b, envelopeOf(wire.KindRevocation, rec))
			}
			copies := b.outboxCopies()
			danger := c.danger == "" || slices.ContainsFunc(rep.Dangers, func(l string) bool { return strings.Contains(l, c.danger) })
			if len(copies) != c.copies || r.recordCount() != c.kept || pulled.Records[hostspool.Failed] != c.failed || !danger || (err != nil) != (c.failed > 0) {
				t.Fatalf("copies %d, kept %d, failed %d, a danger line with %q: %v, error %v; want %d, %d, %d, %v and an error only when a record failed",
					len(copies), r.recordCount(), pulled.Records[hostspool.Failed], c.danger, danger, err, c.copies, c.kept, c.failed, c.danger != "")
			}
			if c.copies > 0 && !bytes.Equal(copies[0].Object, rec.Raw) {
				t.Errorf("the copy holds %q, want the record's bytes", copies[0].Object)
			}
			if c.kept > 0 && !r.listed(revoked) {
				t.Errorf("the kept record is not rendered into the KRL")
			}
		})
	}
}
