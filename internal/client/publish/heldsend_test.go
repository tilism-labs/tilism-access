package publish

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/signer"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func (w *world) backupSigner(t *testing.T) ssh.Signer {
	t.Helper()
	raw, err := os.ReadFile(w.backupFile)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := ssh.ParsePrivateKeyWithPassphrase(raw, []byte(backupPassphrase))
	if err != nil {
		t.Fatal(err)
	}
	return backup
}

func (w *world) holdAfter(t *testing.T, prev *commonv1.Entry, edit func(*bundle.Grants), also ...ssh.Signer) *commonv1.Entry {
	t.Helper()
	g := grantsOf(t, prev)
	g.Version, g.Previous, g.HostCert, g.HostCertKeep = g.Version+1, bundle.RecordID(prev.GetObject()), "", true
	edit(&g)
	entry := w.signedEntry(t, g)
	for _, s := range also {
		sig, err := sshsig.Sign(s, bundle.NamespaceGrants, entry.GetObject())
		if err != nil {
			t.Fatal(err)
		}
		entry.Sigs = append(entry.Sigs, sig)
	}
	if err := held.KeepGrants(w.paths.Owner, w.headDoc(t), []*commonv1.Entry{entry}); err != nil {
		t.Fatal(err)
	}
	return entry
}

func (w *world) forgetHeld(t *testing.T) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(w.paths.Owner, "held")); err != nil {
		t.Fatal(err)
	}
}

func (w *world) versionsAt(t *testing.T, server string) []uint64 {
	t.Helper()
	var versions []uint64
	for i := 0; ; i++ {
		w.co.mu.Lock()
		more := i < len(w.co.chains[server])
		w.co.mu.Unlock()
		if !more {
			return versions
		}
		entry, _ := w.co.chainAt(t, server, i)
		versions = append(versions, grantsOf(t, entry).Version)
	}
}

// TestPublishSendsHeldDocumentsAboveTheFloorFirst: a publish uploads the held documents above a server's floor, oldest
// first, before it signs, so that no fork is signed beside a document that `host push` may have put on a host.
func TestPublishSendsHeldDocumentsAboveTheFloorFirst(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		hold     func(t *testing.T, w *world, first *commonv1.Entry)
		chain    []uint64
		previous int
	}{
		{"a held version above the floor", func(t *testing.T, w *world, first *commonv1.Entry) {
			w.holdAfter(t, first, func(*bundle.Grants) {})
		}, []uint64{1, 2, 3}, 2},
		{"a held version at the floor and none above it", func(*testing.T, *world, *commonv1.Entry) {}, []uint64{1, 2}, 1},
		{"2 held versions above the floor", func(t *testing.T, w *world, first *commonv1.Entry) {
			w.holdAfter(t, w.holdAfter(t, first, func(*bundle.Grants) {}), func(*bundle.Grants) {})
		}, []uint64{1, 2, 3, 4}, 3},
		{"a held version that does not tie to the head, and one after it that does", func(t *testing.T, w *world, first *commonv1.Entry) {
			untied := w.holdAfter(t, first, func(g *bundle.Grants) { g.Expires++ })
			w.holdAfter(t, untied, func(g *bundle.Grants) { g.Expires-- })
		}, []uint64{1, 2}, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			first, _ := w.co.chainAt(t, "web1", 0)
			tc.hold(t, w, first)
			uploads := len(w.co.grants)
			if _, err := w.publishFile(t, serversChanged); err != nil {
				t.Fatalf("publish: %v", err)
			}
			if got := w.versionsAt(t, "web1"); !slices.Equal(got, tc.chain) {
				t.Errorf("web1's chain at the service has the versions %v, want %v", got, tc.chain)
			}
			if got := len(w.co.grants) - uploads; got != len(tc.chain) {
				t.Errorf("the coordinator was sent %d documents, want %d", got, len(tc.chain))
			}
			last, _ := w.co.chainAt(t, "web1", len(tc.chain)-1)
			before, hash := w.co.chainAt(t, "web1", tc.previous-1)
			if g := grantsOf(t, last); g.Previous != hash || bundle.RecordID(before.GetObject()) != hash {
				t.Errorf("the publish's own document for web1 follows %q, want %q, the version %d that the service holds", g.Previous, hash, tc.previous)
			}
			if floor := w.state(t).Grants["web1"]; floor.Version != uint64(len(tc.chain)) || floor.Policy != 3 {
				t.Errorf("the floor of web1 is %+v, want version %d tied to policy 3", floor, len(tc.chain))
			}
		})
	}
}

// TestAHeldUploadStopsThePublishOnlyWhenTheServiceGaveNoVerdict: a refused held document does not stop the publish, which would keep an owner from a revocation,
// while an upload with no verdict does, because the publish would sign a fork beside it.
func TestAHeldUploadStopsThePublishOnlyWhenTheServiceGaveNoVerdict(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		prepare func(t *testing.T, w *world, first *commonv1.Entry)
		wantErr string
		said    []string
		held    int
	}{
		{"a document that the service refuses", func(t *testing.T, w *world, first *commonv1.Entry) {
			refused := w.holdAfter(t, first, func(g *bundle.Grants) { g.Version, g.Previous = 3, "sha256:"+strings.Repeat("b", 64) })
			w.holdAfter(t, refused, func(*bundle.Grants) {})
		}, "", []string{"refused version 3 of the grants document of web1, which this device holds and may have pushed: REFUSAL_CHAIN", "which this device holds and may have pushed"}, 4},
		{"a store that can't be read", func(t *testing.T, w *world, _ *commonv1.Entry) {
			w.forgetHeld(t)
			if err := os.WriteFile(filepath.Join(w.paths.Owner, "held"), []byte("not a directory"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "", []string{"could not read the grants documents that this device holds for web1", "could not read the grants documents that this device holds for web2"}, 0},
		{"a held file that is no version", func(t *testing.T, w *world, _ *commonv1.Entry) {
			if err := os.WriteFile(filepath.Join(w.paths.Owner, "held", "grants", "web1", "stray.txt"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "", []string{"did not send the held file", "stray.txt", "its name is not a version and .json"}, 2},
		{"an upload with no verdict", func(t *testing.T, w *world, first *commonv1.Entry) {
			w.holdAfter(t, first, func(*bundle.Grants) {})
			w.co.answerGrants.Store(&grantsDown)
		}, "could not be sent", nil, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
				t.Fatal(err)
			}
			first, _ := w.co.chainAt(t, "web1", 0)
			tc.prepare(t, w, first)
			policies := len(w.co.requests)
			w.out.Reset()
			_, err := w.publishFile(t, serversChanged)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("publish: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("publish = %v, want an error that says %q", err, tc.wantErr)
			case tc.wantErr != "" && len(w.co.requests) != policies:
				t.Errorf("the coordinator took %d policies after the failed upload, want none", len(w.co.requests)-policies)
			case tc.wantErr == "" && len(w.co.requests) != policies+1:
				t.Errorf("the coordinator took %d policies, want the 1 that the publish signed", len(w.co.requests)-policies)
			}
			for _, s := range tc.said {
				if strings.Count(w.out.String(), s) != 1 {
					t.Errorf("the output is %q, want %q once", w.out.String(), s)
				}
			}
			if c, _, err := held.Load(w.paths.Owner, tenant, "web1"); tc.held > 0 && (err != nil || len(c.Grants) != tc.held) {
				t.Errorf("web1 holds %d documents (%v), want %d", len(c.Grants), err, tc.held)
			}
		})
	}
}

func TestAKeptPolicyThatTheServiceRefusedKeepsNoDocumentsOnTheNextRun(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.co.refuse.Store(true)
	if _, err := w.publishFile(t, serversChanged); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("the publish that the service refuses = %v, want the refusal", err)
	}
	w.co.refuse.Store(false)
	w.co.downPublish.Store(true)
	w.admin.In = strings.NewReader("y\n")
	if _, err := w.publisher().PublishWithHashes(t.Context()); err == nil || !strings.Contains(err.Error(), "could not be sent") {
		t.Fatalf("the run that sends the kept change = %v, want an upload with no verdict", err)
	}
	for _, server := range []string{"web1", "web2"} {
		if c, _, err := held.Load(w.paths.Owner, tenant, server); err != nil || len(c.Grants) != 1 {
			t.Errorf("%s holds %d documents (%v), want only the version 1 that the service took", server, len(c.Grants), err)
		}
	}
}

func TestAChangeThatWaitsForMoreKeysKeepsItsDocumentsWhereItSignsThem(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	w.writePolicy(t, "hosts: {}\n")
	w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
	w.follow(t)
	w.writePolicy(t, serversFile)
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("the change that needs 2 keys for its documents: publish = %v, want %v", err, ErrChangeWaits)
	}
	for _, server := range []string{"web1", "web2"} {
		c, _, err := held.Load(w.paths.Owner, tenant, server)
		if err != nil || len(c.Grants) != 1 || c.Grants[0].Hash != grantsHashOf(t, w.keptChange(t), server) {
			t.Errorf("%s: %d documents are held (%v), want the 1 that the waiting change keeps", server, len(c.Grants), err)
		}
	}
}

func TestARerunOfAWaitingChangeSendsNoHeldDocumentBeforeItsPolicy(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	now := time.Now()
	w.admin.Now = func() time.Time { return now }
	w.co.now = w.admin.Now
	if _, err := w.publishFile(t, serversFile); err != nil {
		t.Fatal(err)
	}
	w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
	w.serveCosigned(t)
	w.follow(t)
	w.writePolicy(t, "hosts: {web1: {}, web2: {root_account: rescue}}\nroutine_sync_hours: 24\n")
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("the change that needs 2 keys: publish = %v, want %v\n%s", err, ErrChangeWaits, w.out.String())
	}
	chain, _, err := held.Load(w.paths.Owner, tenant, "web1")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(chain.Grants, func(d held.Document) bool { return d.Hash == grantsHashOf(t, w.keptChange(t), "web1") })
	if i < 0 {
		t.Fatalf("web1 holds %d documents, none of them the waiting change's", len(chain.Grants))
	}
	if _, doc, err := heldGrants("web1", chain.Grants[i]); err != nil || signer.CheckBundleTie(w.headDoc(t), doc) != nil {
		t.Fatalf("the waiting change's web1 document does not tie to the head (%v), so the rerun would not reach the upload", err)
	}
	uploads := len(w.co.grants)
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("the rerun: publish = %v, want %v", err, ErrChangeWaits)
	}
	if got := len(w.co.grants) - uploads; got != 0 {
		t.Errorf("the rerun uploaded %d grants documents before the change's policy, want none", got)
	}
}

func TestAHeldDocumentSignedBelowTheThresholdOfTheDocumentItFollowsIsNotSentAfterAnotherDeviceCompletedTheChange(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	now := time.Now()
	w.admin.Now = func() time.Time { return now }
	w.co.now = w.admin.Now
	if _, err := w.publishFile(t, serversFile); err != nil {
		t.Fatal(err)
	}
	w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
	w.serveCosigned(t)
	w.follow(t)
	w.writePolicy(t, "hosts: {web1: {}, web2: {root_account: rescue}}\nroutine_sync_hours: 24\n")
	w.admin.In = strings.NewReader("y\n")
	if err := w.publish(t); !errors.Is(err, ErrChangeWaits) {
		t.Fatalf("the change that needs 2 keys: publish = %v, want %v\n%s", err, ErrChangeWaits, w.out.String())
	}
	kept := w.keptChange(t)
	doc, err := kept.Doc()
	if err != nil {
		t.Fatal(err)
	}
	w.co.put(doc.Version, alsoSignedBy(t, kept, w.phone).Pair.Policy)
	if err := w.publish(t); err == nil || errors.Is(err, ErrChangeWaits) || !strings.Contains(err.Error(), "got no grants document") {
		t.Fatalf("the publish that records the completed change = %v, want the servers that lag named", err)
	}
	head := w.headDoc(t)
	for _, server := range []string{"web1", "web2"} {
		chain, _, err := held.Load(w.paths.Owner, tenant, server)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(chain.Grants, func(d held.Document) bool { return d.Hash == grantsHashOf(t, kept, server) })
		if i < 0 {
			t.Fatalf("%s holds %d documents, none of them the completed change's", server, len(chain.Grants))
		}
		if _, g, err := heldGrants(server, chain.Grants[i]); err != nil || signer.CheckBundleTie(head, g) != nil {
			t.Fatalf("the completed change's document for %s does not tie to the head (%v), so the publish would reach its upload", server, err)
		}
	}
	floors, uploads := w.state(t).Grants, len(w.co.grants)
	w.admin.In = strings.NewReader("y\n")
	err = w.publish(t)
	if errors.Is(err, keys.ErrGrantsRollback) {
		t.Fatalf("the publish after it: %v, want no rollback", err)
	}
	if got := len(w.co.grants) - uploads; got != 0 {
		t.Errorf("the publish sent %d grants documents, want none: each holds 1 of the head's 2 signatures", got)
	}
	if got := w.state(t).Grants; !maps.Equal(got, floors) {
		t.Errorf("the floors are %+v, want %+v as before the publish", got, floors)
	}
}

func TestAHeldDocumentIsCountedUnderTheThresholdOfTheDocumentItFollows(t *testing.T) {
	t.Parallel()
	const below = "1 signatures from the admin keys, and admin_threshold is 2"
	tests := []struct {
		name     string
		from, to uint64
		held     int
		recovery bool
		noPolicy bool
		want     []uint64
		said     string
	}{
		{"a threshold lowered from 2 to 1, which the floor's 2 still needs", 2, 1, 1, false, false, []uint64{1, 2}, below},
		{"a threshold raised from 1 to 2, which the floor's 1 is met by", 1, 2, 1, true, false, []uint64{1, 2}, ""},
		{"a threshold raised from 1 to 2, which no recovery key signed", 1, 2, 1, false, false, []uint64{1}, "no recovery key of the applied document signed"},
		{"a threshold raised from 1 to 2, and a second document that follows the first's 2", 1, 2, 2, true, false, []uint64{1, 2}, below},
		{"a threshold lowered from 2 to 1 and a floor that records no policy", 2, 1, 1, false, true, []uint64{1, 2}, "the floor records version 2 and no policy that it ties to"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			now := time.Now()
			w.admin.Now = func() time.Time { return now }
			w.co.now = w.admin.Now
			if _, err := w.publishFile(t, serversFile); err != nil {
				t.Fatal(err)
			}
			if tc.from == 2 {
				w.phonePublishes(t, func(d *policydoc.Doc) { d.AdminThreshold = 2 })
				w.serveCosigned(t)
				w.follow(t)
			}
			w.nextPolicy(t, func(d *policydoc.Doc) { d.AdminThreshold = tc.to }, tc.from == 2)
			w.publishWhileServersLag(t)
			prev, _ := w.co.chainAt(t, "web1", len(w.versionsAt(t, "web1"))-1)
			for i := range tc.held {
				var also []ssh.Signer
				if tc.recovery && i == 0 {
					also = append(also, w.backupSigner(t))
				}
				prev = w.holdAfter(t, prev, func(g *bundle.Grants) { g.AdminThreshold = tc.to }, also...)
			}
			if tc.noPolicy {
				s := w.state(t)
				floor := s.Grants["web1"]
				floor.Policy = 0
				s.Grants["web1"] = floor
				if err := keys.Save(w.paths.Owner, s); err != nil {
					t.Fatal(err)
				}
			}
			w.out.Reset()
			w.publishWhileServersLag(t)
			if got := w.versionsAt(t, "web1"); !slices.Equal(got, tc.want) {
				t.Errorf("web1's chain at the service has the versions %v, want %v", got, tc.want)
			}
			wantLines := 0
			if tc.said != "" && !tc.noPolicy {
				wantLines = 1
			}
			if got := strings.Count(w.out.String(), "did not send version"); got != wantLines {
				t.Errorf("the output names %d held documents that were not sent, want %d: %q", got, wantLines, w.out.String())
			}
			if tc.said != "" && strings.Count(w.out.String(), tc.said) != 1 {
				t.Errorf("the output is %q, want %q once", w.out.String(), tc.said)
			}
		})
	}
}

func (w *world) publishWhileServersLag(t *testing.T) {
	t.Helper()
	if err := w.publish(t); err == nil || !strings.Contains(err.Error(), "got no grants document") {
		t.Fatalf("publish = %v, want the servers that lag named\n%s", err, w.out.String())
	}
}

func (w *world) serveCosigned(t *testing.T) {
	t.Helper()
	head := w.headDoc(t)
	for _, server := range []string{"web1", "web2"} {
		w.co.mu.Lock()
		chain := w.co.chains[server]
		w.co.mu.Unlock()
		if len(chain) == 0 {
			t.Fatalf("the coordinator holds no document for %s", server)
		}
		prev := chain[len(chain)-1]
		g := grantsOf(t, prev)
		g.Version, g.Previous, g.AdminThreshold = g.Version+1, bundle.RecordID(prev.GetObject()), head.AdminThreshold
		g.HostCert, g.HostCertKeep = "", true
		_, raw, err := bundle.NewGrantsDraft(g)
		if err != nil {
			t.Fatal(err)
		}
		phone, err := sshsig.Sign(w.phone, bundle.NamespaceGrants, raw)
		if err != nil {
			t.Fatal(err)
		}
		entry := &commonv1.Entry{Object: raw, Sigs: [][]byte{phone, w.sign(t, bundle.NamespaceGrants, raw)}}
		w.co.mu.Lock()
		w.co.chains[server] = append(w.co.chains[server], entry)
		w.co.mu.Unlock()
	}
}

func grantsHashOf(t *testing.T, c changes.Change, server string) string {
	t.Helper()
	for _, g := range c.Grants {
		if g.Server == server {
			return bundle.RecordID(g.Request.GetGrants().GetObject())
		}
	}
	t.Fatalf("the change has no document for %s", server)
	return ""
}

var grantsDown = func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
	return nil, errors.New("the store is down")
}
