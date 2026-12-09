package publish

import (
	"bytes"
	"cmp"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/hostcert"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const enrolFile = "hosts: {web1: {}}\nroutine_sync_hours: 24\n"

func enrolWorld(t *testing.T, opts ...worldOption) *world {
	t.Helper()
	w := newWorld(t, "", nil, opts...)
	if err := w.publish(t); err != nil {
		t.Fatalf("the first publish: %v", err)
	}
	w.co.needsHostKey.Store(true)
	narrowing, sync := keyLineOf(t), p384LineOf(t)
	w.co.coordKeys.Store(&ownerv1.GetCoordinatorKeysResponse{SyncKeys: []string{sync}, NarrowingKey: &narrowing})
	w.writePolicy(t, enrolFile)
	w.admin.In = strings.NewReader("y\n")
	return w
}

func (w *world) enrolment(t *testing.T, pin hosts.Pin) Enrolment {
	t.Helper()
	_, key := ed25519Signer(t)
	return Enrolment{
		Name: "web1", Head: w.state(t).Head.Hash, Version: 1,
		Record: hosts.Host{Key: key, ReportKey: p384LineOf(t), Pin: pin, EnrolledAt: w.admin.Now().Unix(), DelegateKey: lineOf(p256Signer(t).PublicKey())},
	}
}

func (w *world) hostsBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(w.paths.Owner, hosts.File))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return raw
}

func (w *world) saveStore(t *testing.T, store hosts.Hosts) {
	t.Helper()
	if err := hosts.Save(w.paths.Owner, store); err != nil {
		t.Fatal(err)
	}
}

func TestAnEnrollingPublishSignsOnlyWhatTheAnchorTrusts(t *testing.T) {
	t.Parallel()
	farFloor := uint64(time.Now().Add(time.Hour).Unix()) //nolint:gosec // G115: the clock is positive
	refuse := func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
		why := ownerv1.Refusal_REFUSAL_NOT_NEWER
		return &ownerv1.PutHostKeyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
	}
	staged := func(t *testing.T, w *world, _ *Enrolment) {
		w.setState(t, func(s *keys.State) {
			s.Keys = append(s.Keys, keys.Key{Label: "added", Pub: keyLineOf(t), Storage: "device", Kind: "device", Staged: true})
		})
	}
	held := func(name string, mine func(t *testing.T, e Enrolment) hosts.Host) func(t *testing.T, w *world, e *Enrolment) {
		return func(t *testing.T, w *world, e *Enrolment) { w.saveStore(t, hosts.Hosts{name: mine(t, *e)}) }
	}
	signed := []string{"sign-host-certs", "sign-publish"}
	tests := []struct {
		name     string
		pin      hosts.Pin
		fault    string
		prepare  func(t *testing.T, w *world, e *Enrolment)
		wantErr  error
		want     string
		saved    bool
		asked    []string
		puts     int
		notNewer bool
	}{
		{name: "an account with no published policy", wantErr: ErrNoHead, prepare: func(t *testing.T, w *world, _ *Enrolment) {
			w.setState(t, func(s *keys.State) { s.Published, s.Head, s.NewAccount = false, nil, true })
		}},
		{name: "a signed pair that waits", wantErr: ErrPairFirst, prepare: func(t *testing.T, w *world, _ *Enrolment) {
			w.writePolicy(t, changedFile)
			w.co.downPublish.Store(true)
			if err := w.publish(t); err == nil {
				t.Fatal("the publish that leaves a pair succeeded against a coordinator that is down")
			}
			w.co.downPublish.Store(false)
			w.writePolicy(t, enrolFile)
			w.admin.In = strings.NewReader("y\n")
		}},
		{name: "the key of the host is held by another host", wantErr: hosts.ErrHeldByOther, prepare: held("db", func(t *testing.T, e Enrolment) hosts.Host {
			return hosts.Host{Key: e.Record.Key, ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}
		})},
		{name: "the report key of the host is held by another host", wantErr: hosts.ErrHeldByOther, prepare: held("db", func(t *testing.T, e Enrolment) hosts.Host {
			return hosts.Host{Key: keyLineOf(t), ReportKey: e.Record.ReportKey, Pin: hosts.PinKnownHosts, EnrolledAt: 1}
		})},
		{name: "a record that pins another key", wantErr: ErrRecordMoved, prepare: held("web1", func(t *testing.T, _ Enrolment) hosts.Host {
			return hosts.Host{Key: keyLineOf(t), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}
		})},
		{name: "a head that a publish of the phone has passed", wantErr: ErrHeadMoved, prepare: func(t *testing.T, w *world, _ *Enrolment) {
			w.phonePublishes(t, func(d *policydoc.Doc) { d.Expires++ })
		}},
		{name: "an anchor of another version than the chain gives", wantErr: ErrAnchorVersion, saved: true, prepare: func(t *testing.T, w *world, e *Enrolment) {
			w.co.keyHost(t, "web1")
			for _, file := range []string{enrolFile, enrolFile + "roles:\n  deploy: {account: deploy}\n", enrolFile + "roles:\n  deploy: {account: deploy}\n" + moreRoles} {
				if _, err := w.publishFile(t, file); err != nil {
					t.Fatalf("publishing web1's first 3 documents: %v", err)
				}
			}
			e.Head = w.state(t).Head.Hash
			w.writePolicy(t, enrolFile+"roles:\n  deploy: {account: deploy}\n"+moreRoles+"  more: {account: more}\n")
			w.admin.In = strings.NewReader("y\n")
		}},
		{name: "a record that pins another key, under a fingerprint pin that this run was not given", pin: hosts.PinFingerprint, wantErr: ErrRecordMoved,
			prepare: held("web1", func(t *testing.T, _ Enrolment) hosts.Host {
				return hosts.Host{Key: keyLineOf(t), ReportKey: p384LineOf(t), Pin: hosts.PinFingerprint, EnrolledAt: 1}
			})},
		{name: "a host whose chain this device can't follow", wantErr: ErrUnfollowed, saved: true, prepare: func(t *testing.T, w *world, e *Enrolment) {
			w.co.keyHost(t, "web1")
			if _, err := w.publishFile(t, enrolFile); err != nil {
				t.Fatalf("publishing web1's first document: %v", err)
			}
			w.serveNext(t, bundle.NamespaceGrants, p256Signer(t), noChange)
			e.Head = w.state(t).Head.Hash
			w.writePolicy(t, enrolFile+"roles:\n  deploy: {account: deploy}\n")
			w.admin.In = strings.NewReader("y\n")
		}},
		{name: "an admin key that goes out in the same publish", wantErr: ErrAdminChange, saved: true, prepare: staged},
		{name: "a threshold that goes out in the same publish", wantErr: ErrAdminChange, saved: true, prepare: func(t *testing.T, w *world, _ *Enrolment) {
			w.setState(t, func(s *keys.State) { s.Require = 2 })
		}},
		{name: "a break-glass key that goes out in the same publish", wantErr: ErrAdminChange, saved: true, prepare: func(t *testing.T, w *world, _ *Enrolment) {
			w.writePolicy(t, enrolFile+"break_glass: ["+emergencyKey(t)+"]\n")
		}},
		{name: "a head that needs 2 admin keys", wantErr: ErrEnrolNeedsKeys, saved: true, prepare: func(t *testing.T, w *world, e *Enrolment) {
			w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
			w.writePolicy(t, "hosts: {}\n")
			w.follow(t)
			w.writePolicy(t, enrolFile)
			w.admin.In = strings.NewReader("y\n")
			e.Head = w.state(t).Head.Hash
		}},
		{name: "a policy.yaml without the host", wantErr: ErrNotInPolicy, saved: true, prepare: func(t *testing.T, w *world, _ *Enrolment) { w.writePolicy(t, changedFile) }},
		{name: "a policy.yaml that is the published policy", wantErr: ErrNoChange, saved: true, prepare: func(t *testing.T, w *world, _ *Enrolment) { w.writePolicy(t, "hosts: {}\n") }},
		{name: "a replaced record whose floor is above now", want: "not one to sign", saved: true, prepare: held("web1", func(t *testing.T, e Enrolment) hosts.Host {
			return hosts.Host{Key: e.Record.Key, ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1, KeyDoc: &hosts.KeptKeyDoc{Floor: farFloor}}
		})},
		{name: "a key document that the coordinator refuses", want: "refused", saved: true, asked: signed, puts: 1, notNewer: true, prepare: func(_ *testing.T, w *world, _ *Enrolment) {
			w.co.answerHostKey.Store(&refuse)
		}},
		{name: "a policy that the coordinator refuses", want: "refused", saved: true, asked: signed, prepare: func(_ *testing.T, w *world, _ *Enrolment) {
			w.co.refuse.Store(true)
		}},
		{name: "a helper that declines the key document", wantErr: ErrEnrolmentDeclined, fault: signertest.FaultDeclineExtras, saved: true, asked: append(slices.Clone(signed), "sign-publish")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := enrolWorld(t)
			e := w.enrolment(t, cmp.Or(tc.pin, hosts.PinKnownHosts))
			if tc.prepare != nil {
				tc.prepare(t, w, &e)
			}
			w.helper.set(t, signertest.FaultEnv, tc.fault)
			before, storeBefore, askedBefore := w.hostsBytes(t), w.hostStore(t), len(w.asked(t))
			_, err := w.publisher().PublishEnrolment(t.Context(), e)
			switch {
			case err == nil:
				t.Fatal("the enrolment was published, want an error")
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Fatalf("the enrolment failed with %v, want %v", err, tc.wantErr)
			case !strings.Contains(err.Error(), tc.want):
				t.Fatalf("the enrolment failed with %v, want it to say %q", err, tc.want)
			}
			if got := slices.Contains(w.state(t).NotNewer, "web1"); got != tc.notNewer {
				t.Errorf("the state records web1 as refused as not newer: %v, want %v", got, tc.notNewer)
			}
			if asked := w.asked(t)[askedBefore:]; !slices.Equal(asked, tc.asked) || len(w.co.hostKeyPuts) != tc.puts {
				t.Errorf("the helper was asked %v and the coordinator took %d key documents, want %v and %d", asked, len(w.co.hostKeyPuts), tc.asked, tc.puts)
			}
			if !tc.saved {
				if !bytes.Equal(w.hostsBytes(t), before) {
					t.Errorf("hosts.json changed on a refusal that comes before the record is saved")
				}
				return
			}
			record := w.hostStore(t)["web1"]
			if record.Key != e.Record.Key || record.ReportKey != e.Record.ReportKey || record.DelegateKey != e.Record.DelegateKey || !reflect.DeepEqual(record.KeyDoc, storeBefore["web1"].KeyDoc) {
				t.Errorf("the record of web1 is %+v, want the enrolled keys, with the delegate key, and the key document that it replaced, %+v", record, storeBefore["web1"].KeyDoc)
			}
		})
	}
}

func TestAnEnrollingPublishIs1ApprovalAndKeepsTheKeyDocument(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		pin       hosts.Pin
		approvals []string
		certified bool
		replaces  bool
		beside    bool
	}{
		{"a known-hosts record", hosts.PinKnownHosts, []string{"sign-host-certs"}, true, false, false},
		{"a first-use record", hosts.PinFirstUse, []string{"sign-publish"}, false, false, false},
		{"a record that a fingerprint replaces", hosts.PinFingerprint, []string{"sign-host-certs"}, true, true, false},
		{"a first-use record of a host whose key document the state keeps beside hosts.json, which drops it", hosts.PinFirstUse, []string{"sign-publish"}, false, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := enrolWorld(t)
			e := w.enrolment(t, tc.pin)
			e.ReplacesKey = tc.replaces
			if tc.beside {
				s := w.state(t)
				s.KeepHostKeyDoc("web1", &hosts.KeptKeyDoc{Floor: 1})
				if err := keys.Save(w.paths.Owner, s); err != nil {
					t.Fatal(err)
				}
			}
			if tc.replaces {
				w.saveStore(t, hosts.Hosts{"web1": {Key: keyLineOf(t), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1, KeyDoc: &hosts.KeptKeyDoc{Floor: 1},
					DelegateKey: lineOf(p256Signer(t).PublicKey())}})
			}
			approvals := t.TempDir()
			w.helper.set(t, signertest.StateEnv, approvals)
			out, err := w.publisher().PublishEnrolment(t.Context(), e)
			if err != nil {
				t.Fatalf("PublishEnrolment: %v", err)
			}
			if got, err := signertest.Approvals(approvals); err != nil || !slices.Equal(got, tc.approvals) {
				t.Errorf("the owner was asked %v (%v), want %v", got, err, tc.approvals)
			}
			if len(w.co.hostKeyPuts) != 1 {
				t.Fatalf("the coordinator took %d key documents, want 1", len(w.co.hostKeyPuts))
			}
			put := w.co.hostKeyPuts[0].GetKeyDoc()
			doc, err := hostreport.DecodeKeyDoc(put.GetPayload())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{signertest.PublicKey()}, hostreport.NamespaceHostKey, put.GetPayload(), put.GetSig()); err != nil {
				t.Errorf("the key document is not signed by the helper's admin key: %v", err)
			}
			if want, err := hostcert.NewKeyDoc(tenant, "web1", mustKey(t, e.Record.ReportKey), time.Unix(int64(doc.TS), 0)); err != nil || !bytes.Equal(want, put.GetPayload()) { //nolint:gosec // G115: the clock is positive
				t.Errorf("the key document is %q (%v), want the one for web1's report key, tenant %s", put.GetPayload(), err, tenant)
			}
			grants := w.sent(t, 0)["web1"]
			record := w.hostStore(t)["web1"]
			if grants.Version != 1 || (grants.HostCert != "") != tc.certified || grants.HostCert != record.HostCert {
				t.Errorf("web1's first document is version %d with certificate %q, and the record holds %q, want version 1 and a certificate that the record holds: %v", grants.Version, grants.HostCert, record.HostCert, tc.certified)
			}
			want := &hosts.KeptKeyDoc{Doc: string(put.GetPayload()), Sig: string(put.GetSig()), Floor: doc.TS, HeadVersion: 1, Uploaded: true}
			if record.Key != e.Record.Key || record.ReportKey != e.Record.ReportKey || record.DelegateKey != e.Record.DelegateKey || record.Pin != tc.pin || !reflect.DeepEqual(record.KeyDoc, want) || !reflect.DeepEqual(out.Kept, want) {
				t.Errorf("hosts.json holds %+v and the call returned %+v, want the enrolled record, with its delegate key, and the key document %+v", record, out.Kept, want)
			}
			if kept := w.state(t).HostKeyDocs; len(kept) != 0 {
				t.Errorf("the state keeps %v beside hosts.json, want nothing once the record keeps web1's document", kept)
			}
			if out.Hashes["web1"] != bundle.RecordID(w.co.heldObject("web1")) || out.Head.Version != 2 || out.Verifier == nil {
				t.Errorf("the call returned the hash %q, the head of version %d and verifier %v, want the document's hash, version 2 and a verifier", out.Hashes["web1"], out.Head.Version, out.Verifier)
			}
		})
	}
}

func mustKey(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	k, err := names.KeyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAnEnrollingPublishLeavesWhatItsFailureNeeds(t *testing.T) {
	t.Parallel()
	failGrants := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
		return nil, errors.New("the grants upload is down")
	}
	failHostKey := func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
		return nil, errors.New("the key document upload is down")
	}
	tests := []struct {
		name        string
		fault       string
		inject      func(t *testing.T, w *world)
		pending     bool
		head        uint64
		puts        int
		kept        bool
		grants      int
		resends     bool
		storeBroken bool
		want        string
	}{
		{name: "after the record is saved, a signature that fails", fault: signertest.FaultFail, head: 1, want: "signing"},
		{name: "after the pair is signed, a policy that cannot be sent", head: 1, pending: true, want: "could not be sent", inject: func(_ *testing.T, w *world) { w.co.downPublish.Store(true) }},
		{name: "after the policy is accepted, a grants upload that fails", head: 2, puts: 1, kept: true, grants: 1, want: "access rules", inject: func(_ *testing.T, w *world) { w.co.answerGrants.Store(&failGrants) }},
		// The service makes the host's row from its key document and refuses a grants document before it, so none goes until it
		// is out.
		{name: "after the policy is accepted, a key document that cannot be sent, which holds the grants documents back", head: 2, puts: 1, resends: true, want: "no access rules were sent",
			inject: func(_ *testing.T, w *world) { w.co.answerHostKey.Store(&failHostKey) }},
		{name: "after the coordinator stored the key document, a save that fails", head: 2, puts: 1, storeBroken: true, want: "could not record it", grants: 1, inject: breakHosts},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := enrolWorld(t)
			e := w.enrolment(t, hosts.PinKnownHosts)
			w.helper.set(t, signertest.FaultEnv, tc.fault)
			if tc.inject != nil {
				tc.inject(t, w)
			}
			_, err := w.publisher().PublishEnrolment(t.Context(), e)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("PublishEnrolment = %v, want an error that says %q", err, tc.want)
			}
			waits, statErr := localstate.PendingPublishExists(w.paths.Owner)
			if statErr != nil || waits != tc.pending || w.state(t).Head.Version != tc.head || len(w.co.hostKeyPuts) != tc.puts {
				t.Errorf("a pair waits = %v (%v), the head is version %d and the coordinator took %d key documents, want %v, %d and %d", waits, statErr, w.state(t).Head.Version, len(w.co.hostKeyPuts), tc.pending, tc.head, tc.puts)
			}
			if len(w.co.grants) != tc.grants {
				t.Errorf("the coordinator saw %d grants uploads, want %d", len(w.co.grants), tc.grants)
			}
			if tc.storeBroken {
				return
			}
			if record := w.hostStore(t)["web1"]; record.Key != e.Record.Key || (record.KeyDoc != nil) != tc.kept {
				t.Errorf("the record of web1 is %+v, want the enrolled key, and a key document when the coordinator took one (%v)", record, tc.kept)
			}
			if tc.resends {
				w.co.answerHostKey.Store(nil)
				w.co.keyHost(t, "web1")
				if err := w.publisher().Publish(t.Context()); err != nil || w.co.heldObject("web1") == nil {
					t.Errorf("the publish that follows is %v and the coordinator holds the document of web1: %v, want it sent", err, w.co.heldObject("web1") != nil)
				}
			}
		})
	}
}

func breakHosts(t *testing.T, w *world) {
	after := func() {
		file := filepath.Join(w.paths.Owner, hosts.File)
		if err := os.Remove(file); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(file, 0o700); err != nil {
			t.Error(err)
		}
	}
	w.co.afterHostKey.Store(&after)
}

func TestAnEnrollingPublishSendsTheOtherServersDocumentsWhateverBecameOfTheKeyDocument(t *testing.T) {
	t.Parallel()
	failHostKey := func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
		return nil, errors.New("the key document upload is down")
	}
	tests := []struct {
		name   string
		inject func(t *testing.T, w *world)
		want   string
		web1   bool
	}{
		{"a key document that can't be sent", func(_ *testing.T, w *world) { w.co.answerHostKey.Store(&failHostKey) }, "no access rules were sent for it", false},
		{"a key document that the service took and this device could not record", breakHosts, "could not record it", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := enrolWorld(t)
			w.co.keyHost(t, "db1")
			if _, err := w.publishFile(t, "hosts: {db1: {}}\nroutine_sync_hours: 24\n"); err != nil {
				t.Fatalf("publishing db1's first document: %v", err)
			}
			e := w.enrolment(t, hosts.PinKnownHosts)
			w.writePolicy(t, "hosts: {db1: {}, web1: {}}\nroutine_sync_hours: 24\nroles:\n  deploy: {account: deploy}\n")
			w.admin.In = strings.NewReader("y\n")
			tc.inject(t, w)
			before := len(w.co.grants)
			_, err := w.publisher().PublishEnrolment(t.Context(), e)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("PublishEnrolment = %v, want an error that says %q", err, tc.want)
			}
			sent := w.sent(t, before)
			if _, db1 := sent["db1"]; !db1 {
				t.Errorf("the coordinator took the grants documents of %v, want db1's among them", slices.Sorted(maps.Keys(sent)))
			}
			if _, web1 := sent["web1"]; web1 != tc.web1 {
				t.Errorf("the coordinator took a grants document of web1: %v, want %v", web1, tc.web1)
			}
		})
	}
}

func (w *world) enrolVersion(t *testing.T, server string) (uint64, error) {
	t.Helper()
	var version uint64
	err := w.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
		service, err := s.Service()
		if err != nil {
			return err
		}
		read, err := w.admin.OpenReadKey(t.Context(), paths.Owner, *s)
		if err != nil {
			return err
		}
		version, err = w.publisher().EnrolVersion(t.Context(), paths, service, s, read.Read, w.headDoc(t), server)
		return err
	})
	return version, err
}

func TestEnrolVersionIsTheVersionOfTheDocumentTheNextPublishSends(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatalf("the publish of the first documents: %v", err)
	}
	for server, want := range map[string]uint64{"web1": 2, "web9": 1} {
		if got, err := w.enrolVersion(t, server); err != nil || got != want {
			t.Errorf("EnrolVersion(%s) = %d, %v, want %d", server, got, err, want)
		}
	}
	sent := len(w.co.grants)
	if _, err := w.publishFile(t, serversChanged); err != nil {
		t.Fatalf("the next publish: %v", err)
	}
	if got := w.sent(t, sent)["web1"].Version; got != 2 {
		t.Errorf("the next publish sent web1 version %d, want the 2 that EnrolVersion said", got)
	}
	w.serveNext(t, bundle.NamespaceGrants, p256Signer(t), noChange)
	if got, err := w.enrolVersion(t, "web1"); !errors.Is(err, ErrUnfollowed) || got != 0 {
		t.Errorf("EnrolVersion(web1) = %d, %v, want 0 and %v", got, err, ErrUnfollowed)
	}
}
