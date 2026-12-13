package publish

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tlmaccess/internal/client/enrol"
	"github.com/tilism-labs/tlmaccess/internal/client/gate"
	"github.com/tilism-labs/tlmaccess/internal/client/hosts"
	"github.com/tilism-labs/tlmaccess/internal/client/keys"
	"github.com/tilism-labs/tlmaccess/internal/client/policy"
	"github.com/tilism-labs/tlmaccess/internal/enroltest"
	"github.com/tilism-labs/tlmaccess/internal/hostcert"
	"github.com/tilism-labs/tlmaccess/pkg/bundle"
	"github.com/tilism-labs/tlmaccess/pkg/hostreport"
	"github.com/tilism-labs/tlmaccess/pkg/names"
	"github.com/tilism-labs/tlmaccess/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tlmaccess/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tlmaccess/pkg/proto/owner/v1"
	"github.com/tilism-labs/tlmaccess/pkg/sshsig"
)

func (a *addWorld) enrolledBy(t *testing.T, pin hosts.Pin) {
	t.Helper()
	var look *LookError
	if pin == hosts.PinFirstUse {
		a.admin.In = strings.NewReader("\ny\n")
		if err := a.add(t, a.args(t)); !errors.As(err, &look) {
			t.Fatalf("the first device's add = %v, want the look that says the key is not confirmed", err)
		}
	} else {
		a.vouch(t)
		if err := a.add(t, a.args(t)); err != nil {
			t.Fatalf("the first device's add: %v\n%s", err, a.out)
		}
	}
	if record := a.hostStore(t)["web1"]; record.Pin != pin || record.KeyDoc == nil || (record.HostCert != "") != pin.Vouches() {
		t.Fatalf("the first device holds %+v, want the pin %s, a key document, and a certificate only if the pin vouches", record, pin)
	}
}

func (a *addWorld) asDevice2(t *testing.T) {
	t.Helper()
	if err := os.Remove(filepath.Join(a.paths.Owner, hosts.File)); err != nil {
		t.Fatal(err)
	}
}

func (a *addWorld) editRecord(t *testing.T, edit func(*hosts.Host)) {
	t.Helper()
	store := a.hostStore(t)
	record := store["web1"]
	edit(&record)
	store["web1"] = record
	a.saveStore(t, store)
}

func (a *addWorld) droppedKey(t *testing.T) ssh.Signer {
	t.Helper()
	k := enroltest.NewSigner(t)
	a.setState(t, func(s *keys.State) { s.DroppedAdmins = append(s.DroppedAdmins, lineOf(k.PublicKey())) })
	return k
}

func (a *addWorld) unreported(t *testing.T, above int64) {
	t.Helper()
	floor := uint64(int64(a.co.servedFloor(t, "web1")) + above) //nolint:gosec // G115: the decoder holds ts to 2^53-1, and the floor stays positive
	a.editRecord(t, func(r *hosts.Host) { r.ReportKey, r.KeyDoc = "", &hosts.KeptKeyDoc{Floor: floor} })
}

func (a *addWorld) serveKeyDocFor(t *testing.T, key ssh.PublicKey, by ssh.Signer, age time.Duration) {
	t.Helper()
	doc := keyDocBy(t, key, by, time.Unix(a.hostStore(t)["web1"].EnrolledAt, 0).Add(age))
	a.co.mu.Lock()
	defer a.co.mu.Unlock()
	a.co.hostKeys = map[string]*commonv1.Signed{"web1": doc}
}

func keyDocBy(t *testing.T, key ssh.PublicKey, by ssh.Signer, at time.Time) *commonv1.Signed {
	t.Helper()
	doc, err := hostcert.NewKeyDoc(tenant, "web1", key, at)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := sshsig.Sign(by, hostreport.NamespaceHostKey, doc)
	if err != nil {
		t.Fatal(err)
	}
	return &commonv1.Signed{Payload: doc, Sig: sig}
}

func TestHostAddOnAKnownHost(t *testing.T) {
	t.Parallel()
	signed := []string{"sign-host-certs", "sign-publish"}
	const removeThenAdd = "tlmaccess host remove web1 and then tlmaccess host add web1 --target "
	noKnownHosts := func(t *testing.T, a *addWorld, _ *HostAdd) { enroltest.Write(t, a.owner.KnownHosts, "") }
	keepsServed := func(t *testing.T, a *addWorld) {
		a.co.mu.Lock()
		served := a.co.hostKeys["web1"]
		a.co.mu.Unlock()
		if err := a.keepsKeyDocBeside(served); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name               string
		first              hosts.Pin
		prepare            func(t *testing.T, a *addWorld, h *HostAdd)
		in                 string
		wantErr            error
		advises            string
		failText           string
		pin                hosts.Pin
		cert               bool
		noKeyDoc           bool
		noReportKey        bool
		floor              func(t *testing.T, a *addWorld) uint64
		asked              []string
		policies, puts     int
		untouched          bool
		wantOut, notOut    string
		noLogin, namesBoth bool
		notNewer           bool
	}{
		{name: "a record that holds all of it, and known_hosts that still vouches, which changes nothing and asks nothing", first: hosts.PinKnownHosts,
			pin: hosts.PinKnownHosts, cert: true, untouched: true, wantOut: "web1 is enrolled: pin known-hosts"},
		{name: "a known-hosts record and a known_hosts with no entry, which keeps the pin", first: hosts.PinKnownHosts, prepare: noKnownHosts,
			pin: hosts.PinKnownHosts, cert: true, untouched: true},
		{name: "a first-use record and a known_hosts that now vouches, which sends the certificate in 1 approval", first: hosts.PinFirstUse, in: "y\n",
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) { a.vouch(t) },
			pin:     hosts.PinKnownHosts, cert: true, asked: signed, policies: 1, wantOut: "sends its host certificate"},
		{name: "a record with no key document, and the service's document for the record's report key", first: hosts.PinKnownHosts,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) { a.editRecord(t, func(r *hosts.Host) { r.KeyDoc = nil }) },
			pin:     hosts.PinKnownHosts, cert: true},
		{name: "a record with no key document, and the service's document for another key, which is refused before anything is signed",
			first: hosts.PinKnownHosts, wantErr: ErrOtherReportKey, advises: removeThenAdd, noKeyDoc: true, untouched: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.editRecord(t, func(r *hosts.Host) { r.KeyDoc = nil })
				a.serveKeyDocFor(t, enroltest.NewReportSigner(t).PublicKey(), a.phone, -time.Hour)
			},
			pin: hosts.PinKnownHosts, cert: true},
		{name: "a record with no key document, and no document at the service, which is sent again as 1 signed alone", first: hosts.PinKnownHosts,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.editRecord(t, func(r *hosts.Host) { r.KeyDoc = nil })
				a.co.mu.Lock()
				defer a.co.mu.Unlock()
				a.co.hostKeys = map[string]*commonv1.Signed{"web1": nil}
			},
			pin: hosts.PinKnownHosts, cert: true, asked: []string{"sign"}, puts: 1},
		{name: "a record with no key document, and a service's document that no admin key signed, which is replaced by 1 signed alone", first: hosts.PinKnownHosts,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.editRecord(t, func(r *hosts.Host) { r.KeyDoc = nil })
				a.serveKeyDocFor(t, a.report.PublicKey(), enroltest.NewSigner(t), time.Hour)
			},
			pin: hosts.PinKnownHosts, cert: true, asked: []string{"sign"}, puts: 1},
		{name: "a record with no key document, and a service that refuses the document signed over one no admin key signed as not newer, which names the way out and leaves hosts.json as it was",
			first: hosts.PinKnownHosts, failText: removeThenAdd, noKeyDoc: true, untouched: true, notNewer: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.editRecord(t, func(r *hosts.Host) { r.KeyDoc = nil })
				a.serveKeyDocFor(t, a.report.PublicKey(), enroltest.NewSigner(t), time.Hour)
				refuse := func(*ownerv1.PutHostKeyRequest) (*ownerv1.PutHostKeyResponse, error) {
					why := ownerv1.Refusal_REFUSAL_NOT_NEWER
					return &ownerv1.PutHostKeyResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
				}
				a.co.answerHostKey.Store(&refuse)
			},
			pin: hosts.PinKnownHosts, cert: true, asked: []string{"sign"}, puts: 1},
		{name: "a policy.yaml that lacks web1, and a newer key document of db1 at the service, which is refused and saves nothing", first: hosts.PinFirstUse, wantErr: ErrFileBehindHead, untouched: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				store := a.hostStore(t)
				store["db1"] = hosts.Host{Key: keyLineOf(t), ReportKey: p384LineOf(t), Pin: hosts.PinKnownHosts, EnrolledAt: 1}
				a.saveStore(t, store)
				a.co.keyHost(t, "db1")
				if _, err := a.publishFile(t, "hosts:\n  web1: {target: "+addTarget+"}\n  db1: {}\nroutine_sync_hours: 24\n"); err != nil {
					t.Fatal(err)
				}
				a.keepsAnOlderKeyDoc(t, "db1")
				a.writePolicy(t, "hosts: {db1: {}}\nroutine_sync_hours: 24\n")
			},
			pin: hosts.PinFirstUse},
		{name: "a policy.yaml with a finding that refuses it, which names the finding", first: hosts.PinFirstUse, wantErr: policy.ErrRefused, untouched: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.writePolicy(t, "hosts: {}\ngrants:\n  - {who: owner, as: deploy, on: ghost}\n")
			},
			pin: hosts.PinFirstUse, wantOut: "ghost"},
		{name: "a head that moves after the check, which the republish refuses and signs nothing over", first: hosts.PinFirstUse, in: "y\n", wantErr: ErrHeadMoved,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.vouch(t)
				a.editRecord(t, func(r *hosts.Host) { r.KeyDoc = nil })
				a.serveKeyDocFor(t, a.report.PublicKey(), enroltest.NewSigner(t), time.Hour)
				moves := func() {
					if _, err := a.tryNextPolicy(func(d *policydoc.Doc) { d.Expires++ }, nil); err != nil {
						t.Error(err)
					}
				}
				a.co.afterHostKey.Store(&moves)
			},
			pin: hosts.PinKnownHosts, asked: []string{"sign"}, puts: 1},
		{name: "no record, and a policy.yaml that lacks web1, which is refused before anything is signed", first: hosts.PinFirstUse, in: "y\n", wantErr: ErrFileBehindHead, untouched: true, noKeyDoc: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.asDevice2(t)
				a.vouch(t)
				a.writePolicy(t, "hosts: {}\n")
			}},
		{name: "no record, a certificate in the head's document and no question to a person, which takes the certificate", first: hosts.PinKnownHosts,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) { a.asDevice2(t); noKnownHosts(t, a, h) },
			pin:     hosts.PinHostCert, cert: true},
		{name: "no record, a certificate in the head's document, a host that has not reported, and the --fingerprint of its key, which pins by the fingerprint and sends the certificate",
			first: hosts.PinKnownHosts, in: "y\n",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.asDevice2(t)
				a.co.reportsAs("web1", nil)
				h.Fingerprint = a.fingerprint()
			},
			pin: hosts.PinFingerprint, cert: true, asked: signed, policies: 1},
		{name: "no record, a certificate in the head's document, a host that has not reported, and nothing that vouches, which is refused before a person is asked",
			first: hosts.PinKnownHosts, in: "y\n", wantErr: ErrNoHeadReport, untouched: true, noKeyDoc: true,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.asDevice2(t)
				noKnownHosts(t, a, h)
				a.co.reportsAs("web1", nil)
			}},
		{name: "no record, a key document that a key the head dropped signed, and the --fingerprint of its key, which pins by the fingerprint with no report key and a floor at the pin, says so and sends the certificate",
			first: hosts.PinKnownHosts, in: "y\n",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.later(time.Minute)
				a.serveKeyDocFor(t, a.report.PublicKey(), a.droppedKey(t), time.Hour)
				a.asDevice2(t)
				h.Fingerprint = a.fingerprint()
			},
			pin: hosts.PinFingerprint, cert: true, noReportKey: true, asked: signed, policies: 1, wantOut: "signed by a key that the policy dropped",
			floor: func(_ *testing.T, a *addWorld) uint64 { return uint64(a.admin.Now().Unix()) }}, //nolint:gosec // G115: the clock is positive
		{name: "no record, a service that holds no key document that counts, as after a full recovery, and the --fingerprint of its key, which pins by the fingerprint with no report key and a floor at the pin",
			first: hosts.PinKnownHosts, in: "y\n",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.later(time.Minute)
				a.co.mu.Lock()
				a.co.hostKeys = map[string]*commonv1.Signed{"web1": nil}
				a.co.mu.Unlock()
				// The service still holds web1's document, which takes its grants, and answers not_found only because it does not count.
				a.co.needsHostKey.Store(false)
				a.asDevice2(t)
				h.Fingerprint = a.fingerprint()
			},
			pin: hosts.PinFingerprint, cert: true, noReportKey: true, asked: signed, policies: 1,
			floor: func(_ *testing.T, a *addWorld) uint64 { return uint64(a.admin.Now().Unix()) }}, //nolint:gosec // G115: the clock is positive
		{name: "no record, a kept document that counts, a served one that a key the head dropped signed, and the --fingerprint of its key, which takes the kept document's report key and floor",
			first: hosts.PinKnownHosts, in: "y\n",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.later(time.Minute)
				a.co.mu.Lock()
				kept, err := a.co.keyDocAt("web1", a.admin.Now().Add(5*time.Minute))
				a.co.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
				if err := a.keepsKeyDocBeside(kept); err != nil {
					t.Fatal(err)
				}
				a.serveKeyDocFor(t, enroltest.NewReportSigner(t).PublicKey(), a.droppedKey(t), time.Hour)
				a.asDevice2(t)
				h.Fingerprint = a.fingerprint()
			},
			pin: hosts.PinFingerprint, cert: true, asked: signed, policies: 1,
			floor: func(_ *testing.T, a *addWorld) uint64 { return uint64(a.admin.Now().Add(5 * time.Minute).Unix()) }}, //nolint:gosec // G115: the clock is positive
		{name: "no record, a kept document after the pin and a served one that a key the head dropped signed both, and the --fingerprint of its key, which pins with no report key and keeps the kept floor",
			first: hosts.PinKnownHosts, in: "y\n",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.later(time.Minute)
				dropped := a.droppedKey(t)
				if err := a.keepsKeyDocBeside(keyDocBy(t, a.report.PublicKey(), dropped, a.admin.Now().Add(5*time.Minute))); err != nil {
					t.Fatal(err)
				}
				a.serveKeyDocFor(t, a.report.PublicKey(), dropped, time.Hour)
				a.asDevice2(t)
				h.Fingerprint = a.fingerprint()
			},
			pin: hosts.PinFingerprint, cert: true, noReportKey: true, asked: signed, policies: 1,
			floor: func(_ *testing.T, a *addWorld) uint64 { return uint64(a.admin.Now().Add(5 * time.Minute).Unix()) }}, //nolint:gosec // G115: the clock is positive
		{name: "no record, a key document that a key this device's chain never held signed, and the --fingerprint of its key, which is refused",
			first: hosts.PinKnownHosts, wantErr: enrol.ErrKeyDocUnverified, untouched: true, noKeyDoc: true,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.serveKeyDocFor(t, a.report.PublicKey(), enroltest.NewSigner(t), time.Hour)
				a.asDevice2(t)
				h.Fingerprint = a.fingerprint()
			}},
		{name: "no record, a certificate in the head's document that no admin key signed, and the --fingerprint of its key, which pins by the fingerprint and sends a new certificate",
			first: hosts.PinKnownHosts, in: "y\n",
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.asDevice2(t)
				a.serveNext(t, bundle.NamespaceGrants, nil, func(g *bundle.Grants) { g.HostCert = hostCertLine(t, a.host.HostKey.PublicKey()) })
				h.Fingerprint = a.fingerprint()
			},
			pin: hosts.PinFingerprint, cert: true, asked: signed, policies: 1},
		{name: "no record, a key document that a key the head dropped signed, and the --fingerprint of another key, which is refused",
			first: hosts.PinKnownHosts, wantErr: hosts.ErrFingerprint, untouched: true, noKeyDoc: true,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.serveKeyDocFor(t, a.report.PublicKey(), a.droppedKey(t), time.Hour)
				a.asDevice2(t)
				h.Fingerprint = ssh.FingerprintSHA256(enroltest.NewSigner(t).PublicKey())
			}},
		{name: "no record, no certificate, a key document that a key the head dropped signed, and only a person's skip, which is refused",
			first: hosts.PinKnownHosts, in: "\n", wantErr: enrol.ErrKeyDocUncounted, untouched: true, noKeyDoc: true,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.serveKeyDocFor(t, a.report.PublicKey(), a.droppedKey(t), time.Hour)
				a.asDevice2(t)
				noKnownHosts(t, a, h)
				a.serveNext(t, bundle.NamespaceGrants, nil, func(g *bundle.Grants) { g.HostCert, g.HostCertKeep = "", true })
			}},
		{name: "a record with no report key below the service's document, which takes its report key and its document and signs nothing", first: hosts.PinKnownHosts,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) { a.unreported(t, -1) },
			pin:     hosts.PinKnownHosts, cert: true,
			floor: func(t *testing.T, a *addWorld) uint64 { return a.co.servedFloor(t, "web1") }},
		{name: "a record with no report key below a service's document whose report key another host holds, which stays unreported and saves nothing", first: hosts.PinKnownHosts,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				a.unreported(t, -1)
				store := a.hostStore(t)
				store["db1"] = hosts.Host{Key: keyLineOf(t), ReportKey: lineOf(a.report.PublicKey()), Pin: hosts.PinKnownHosts, EnrolledAt: 1}
				a.saveStore(t, store)
			},
			pin: hosts.PinKnownHosts, cert: true, noReportKey: true, untouched: true},
		{name: "a record with no report key above the service's document, which stays unreported and saves nothing", first: hosts.PinKnownHosts,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) { a.unreported(t, 60) },
			pin:     hosts.PinKnownHosts, cert: true, noReportKey: true, untouched: true, wantOut: "signed by a key that the policy dropped"},
		{name: "no record and no certificate, which a person's skip pins as first-use with no enrol", first: hosts.PinFirstUse, in: "\n",
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) { keepsServed(t, a); a.asDevice2(t) },
			pin:     hosts.PinFirstUse, wantOut: "Its key is not confirmed"},
		{name: "no record and no certificate, and a document older than the one that this device kept, which is refused before anything is saved",
			first: hosts.PinFirstUse, in: "\n", wantErr: hostreport.ErrNotNewer, untouched: true, noKeyDoc: true,
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) {
				keepsServed(t, a)
				a.serveKeyDocFor(t, a.report.PublicKey(), a.phone, -time.Hour)
				a.asDevice2(t)
			}},
		{name: "no record and no certificate, and a known_hosts that vouches, which pins it and sends the certificate", first: hosts.PinFirstUse, in: "y\n",
			prepare: func(t *testing.T, a *addWorld, _ *HostAdd) { a.asDevice2(t); a.vouch(t) },
			pin:     hosts.PinKnownHosts, cert: true, asked: signed, policies: 1},
		{name: "a record with another key that a --fingerprint accepts", first: hosts.PinKnownHosts, wantErr: ErrNotBuiltYet,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				a.editRecord(t, func(r *hosts.Host) { r.Key = keyLineOf(t) })
				h.Fingerprint = a.fingerprint()
			},
			pin: hosts.PinKnownHosts, cert: true, untouched: true},
		{name: "a first-use record and the --fingerprint of its key, which pins it with no login and sends the certificate", first: hosts.PinFirstUse, in: "y\n",
			prepare: func(_ *testing.T, a *addWorld, h *HostAdd) { h.Fingerprint = a.fingerprint() },
			pin:     hosts.PinFingerprint, cert: true, asked: signed, policies: 1, noLogin: true, wantOut: "sends its host certificate"},
		{name: "a first-use record and the --fingerprint of another key, which is refused with both fingerprints named and no login", first: hosts.PinFirstUse,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				h.Fingerprint = ssh.FingerprintSHA256(enroltest.NewSigner(t).PublicKey())
			},
			wantErr: hosts.ErrFingerprint, pin: hosts.PinFirstUse, untouched: true, noLogin: true, namesBoth: true},
		{name: "a head that dropped the host since this device stored it, and the --fingerprint of its key, which is refused before any enrol", first: hosts.PinFirstUse,
			prepare: func(t *testing.T, a *addWorld, h *HostAdd) {
				h.Fingerprint = a.fingerprint()
				if _, err := a.tryNextPolicy(func(d *policydoc.Doc) {
					d.Hosts, d.Grants = policydoc.Entries[policydoc.Host]{}, policydoc.List[policydoc.Grant]{}
				}, nil); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: ErrHostDropped, pin: hosts.PinFirstUse, untouched: true, noLogin: true},
		{name: "a --service for a host that the head names, which is refused with the way to enrol it again, and nothing is signed", first: hosts.PinFirstUse,
			prepare: func(_ *testing.T, _ *addWorld, h *HostAdd) { h.Service = "https://coordinator.lan.test:8443" },
			wantErr: ErrServiceOfKnownHost, advises: "tlmaccess host remove web1 and then tlmaccess host add web1 --target ", pin: hosts.PinFirstUse, untouched: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := newAddWorld(t)
			a.enrolledBy(t, tc.first)
			h := a.args(t)
			if tc.prepare != nil {
				tc.prepare(t, a, &h)
			}
			a.admin.In = strings.NewReader(tc.in)
			hostsBefore, askedBefore, policiesBefore, putsBefore, ranBefore, grantsBefore, connsBefore :=
				a.hostsBytes(t), len(a.asked(t)), len(a.co.requests), len(a.co.hostKeyPuts), len(a.ranOnHost()), len(a.co.grants), len(a.host.Seen())
			switch err := a.add(t, h); {
			case tc.failText != "":
				if err == nil || !strings.Contains(err.Error(), tc.failText) {
					t.Fatalf("AddHost = %v, want a failure that says %q\n%s", err, tc.failText, a.out)
				}
			case !errors.Is(err, tc.wantErr):
				t.Fatalf("AddHost = %v, want %v\n%s", err, tc.wantErr, a.out)
			case tc.advises != "" && (err == nil || !strings.Contains(err.Error(), tc.advises)):
				t.Fatalf("the refusal %q does not say %q", err, tc.advises)
			case tc.namesBoth:
				for _, fingerprint := range []string{a.fingerprint(), h.Fingerprint} {
					if !strings.Contains(err.Error(), fingerprint) {
						t.Errorf("the refusal %q does not name %s", err, fingerprint)
					}
				}
			}
			if tc.noLogin {
				for i, c := range a.host.Seen()[connsBefore:] {
					if c.Offered != 0 || c.Command != "" {
						t.Errorf("connection %d was offered %d keys and ran %q, and a run with no login offers none", i, c.Offered, c.Command)
					}
				}
			}
			record := a.hostStore(t)["web1"]
			if record.Pin != tc.pin || (record.HostCert != "") != tc.cert || (record.KeyDoc == nil) != tc.noKeyDoc || (tc.pin != "" && (record.ReportKey == "") != tc.noReportKey) {
				t.Errorf("the record of web1 is %+v, want the pin %s, a key document: %v, a certificate: %v, and a report key: %v", record, tc.pin, !tc.noKeyDoc, tc.cert, !tc.noReportKey)
			}
			if record.ReportKey != "" && !names.SameKey(record.ReportKey, lineOf(a.report.PublicKey())) {
				t.Errorf("the record of web1 holds the report key %s, want the host's, %s", record.ReportKey, lineOf(a.report.PublicKey()))
			}
			if tc.floor != nil && (record.KeyDoc == nil || record.KeyDoc.Floor != tc.floor(t, a)) {
				t.Errorf("the record of web1 keeps the key document %+v, want the floor %d", record.KeyDoc, tc.floor(t, a))
			}
			if got := slices.Contains(a.state(t).NotNewer, "web1"); got != tc.notNewer {
				t.Errorf("the state records web1 as refused as not newer: %v, want %v", got, tc.notNewer)
			}
			if _, kept := a.state(t).HostKeyDocs["web1"]; kept && record.Pin != "" {
				t.Errorf("the state keeps a key document of web1 beside its record, which keeps the document")
			}
			if got := a.asked(t)[askedBefore:]; !slices.Equal(got, tc.asked) || len(a.co.requests)-policiesBefore != tc.policies || len(a.co.hostKeyPuts)-putsBefore != tc.puts {
				t.Errorf("the helper signed %v, and the coordinator took %d policies and %d key documents, want %v, %d and %d",
					got, len(a.co.requests)-policiesBefore, len(a.co.hostKeyPuts)-putsBefore, tc.asked, tc.policies, tc.puts)
			}
			if ran := a.ranOnHost()[ranBefore:]; len(ran) != 0 {
				t.Errorf("the host was installed or enrolled again: %q", ran)
			}
			if tc.untouched && !bytes.Equal(a.hostsBytes(t), hostsBefore) {
				t.Errorf("hosts.json changed:\n%s", a.hostsBytes(t))
			}
			if tc.policies == 1 {
				if sent := a.sent(t, grantsBefore)["web1"]; sent.HostCert != record.HostCert {
					t.Errorf("the grants document that was sent carries the certificate %q, and the record holds %q", sent.HostCert, record.HostCert)
				}
			}
			if tc.wantOut != "" && !strings.Contains(a.out.String(), tc.wantOut) {
				t.Errorf("the output lacks %q:\n%s", tc.wantOut, a.out)
			}
		})
	}
}

func TestTheAddAgainAdviceNamesATargetThatHostAddTakes(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, target, want string }{
		{"a host with a target", "deploy@web1.example", "tlmaccess host add web1 --target deploy@web1.example"},
		{"a host reached by its name", "web1", "tlmaccess host add web1 --target USER@HOST"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ad := &addition{a: HostAdd{Name: "web1"}, target: tc.target}
			if got := ad.addAgain(); got != tc.want {
				t.Errorf("addAgain = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSignKeyDocAloneNeedsAPublishedBaseline(t *testing.T) {
	t.Parallel()
	admin := p256Signer(t)
	report, _ := p384Signer(t)
	doc, err := hostcert.NewKeyDoc(tenant, "web1", report.PublicKey(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		baseline gate.Baseline
		want     error
	}{
		{"an account with no published policy", gate.Baseline{NewAccount: true}, gate.ErrNoBaseline},
		{"an account with a published policy", gate.Baseline{Published: true}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sig, err := signKeyDocAlone(gate.New(admin).WithBaseline(tc.baseline), doc)
			if !errors.Is(err, tc.want) {
				t.Fatalf("signKeyDocAlone = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				return
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{admin.PublicKey()}, hostreport.NamespaceHostKey, doc, sig); err != nil {
				t.Errorf("the signature does not verify: %v", err)
			}
		})
	}
}
