package publish

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func TestAPublishKeepsEachDocumentItSendsBeforeTheServiceHasIt(t *testing.T) {
	t.Parallel()
	t.Run("a first and a later publish keep the documents that the service took", func(t *testing.T) {
		t.Parallel()
		w, _ := serverWorld(t, "")
		first, err := w.publisher().PublishWithHashes(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.publishFile(t, serversChanged); err != nil {
			t.Fatal(err)
		}
		for _, server := range []string{"web1", "web2"} {
			c, skipped, err := held.Load(w.paths.Owner, tenant, server)
			if err != nil || len(skipped) != 0 || len(c.Grants) != 2 {
				t.Fatalf("%s: Load = %d documents, %v, %v, want its 2 documents", server, len(c.Grants), skipped, err)
			}
			if c.Grants[0].Version != 1 || c.Grants[0].Hash != first[server] || c.Grants[1].Version != 2 || c.Grants[1].Previous != first[server] {
				t.Errorf("%s: the held documents are %+v, want version 1 with the hash %q that the service took, then version 2 after it", server, c.Grants, first[server])
			}
		}
	})
	t.Run("a policy upload that fails after the signing still leaves the documents held", func(t *testing.T) {
		t.Parallel()
		w, _ := serverWorld(t, "")
		w.co.downPublish.Store(true)
		if _, err := w.publisher().PublishWithHashes(t.Context()); err == nil {
			t.Fatal("the publish succeeded against a service that takes no policy")
		}
		for _, server := range []string{"web1", "web2"} {
			if c, _, err := held.Load(w.paths.Owner, tenant, server); err != nil || len(c.Grants) != 1 || w.co.heldObject(server) != nil {
				t.Errorf("%s: %d documents held (%v), and the service holds %q, want 1 held and none at the service", server, len(c.Grants), err, w.co.heldObject(server))
			}
		}
	})
}

func TestARevocationIsKeptBeforeItIsPosted(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		revoke func(t *testing.T, w *revokeWorld) error
	}{
		{"an agent record", func(t *testing.T, w *revokeWorld) error {
			return w.publisher().RevokeAgent(t.Context(), botName)
		}},
		{"an owner record", func(t *testing.T, w *revokeWorld) error {
			return w.publisher().RevokeCert(t.Context(), 1201)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newRevokeWorld(t)
			fail := func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
				return nil, errors.New("the store is down")
			}
			w.co.answerRecords.Store(&fail)
			if err := tc.revoke(t, w); !errors.Is(err, ErrRecordHeld) {
				t.Fatalf("the revoke = %v against a service that failed the post, want %v", err, ErrRecordHeld)
			}
			c, skipped, err := held.Load(w.paths.Owner, w.headDoc(t).Tenant, botServer)
			if err != nil || len(skipped) != 0 || len(c.Records) != 1 || len(w.co.posted) != 1 {
				t.Fatalf("Load = %d records, %v, %v, and the service was sent %d, want 1 of each", len(c.Records), skipped, err, len(w.co.posted))
			}
			if c.Records[0].ID != bundle.RecordID(w.co.posted[0].GetObject()) || c.Records[0].TS != uint64(w.now.Unix()) { //nolint:gosec // G115: the clock is after 1970
				t.Errorf("the held record is %s at %d, want the record that was sent, %s at %d", c.Records[0].ID, c.Records[0].TS, bundle.RecordID(w.co.posted[0].GetObject()), w.now.Unix())
			}
		})
	}
}

func TestAFailedKeepStillUploadsTheDocumentAndPostsTheRecord(t *testing.T) {
	t.Parallel()
	blockStore := func(t *testing.T, w *world) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(w.paths.Owner, "held"), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a grants document", func(t *testing.T) {
		t.Parallel()
		w, _ := serverWorld(t, "")
		blockStore(t, w)
		if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
			t.Fatalf("publish: %v", err)
		}
		if w.co.heldObject("web1") == nil || strings.Count(w.out.String(), "can't deliver these grants documents") != 1 {
			t.Errorf("the service holds %q for web1, and the owner was told:\n%s\nwant the document uploaded and 1 line about the keep", w.co.heldObject("web1"), w.out)
		}
	})
	t.Run("a record", func(t *testing.T) {
		t.Parallel()
		w := newRevokeWorld(t)
		blockStore(t, w.world)
		if err := w.publisher().RevokeCert(t.Context(), 1201); err != nil {
			t.Fatalf("RevokeCert: %v", err)
		}
		if len(w.co.posted) != 1 || strings.Count(w.out.String(), "can't deliver this record") != 1 {
			t.Errorf("the service was sent %d records, and the owner was told:\n%s\nwant the record posted and 1 line about the keep", len(w.co.posted), w.out)
		}
	})
}

func TestARefusedUploadDropsTheDocumentsItKept(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		refuse func(w *world)
		held   map[string]int
	}{
		{"a policy that the service refuses", func(w *world) { w.co.refuse.Store(true) }, map[string]int{"web1": 0, "web2": 0}},
		{"a grants document that the service refuses", func(w *world) {
			why := ownerv1.Refusal_REFUSAL_CHAIN
			answer := func(*ownerv1.PublishGrantsRequest) (*ownerv1.PublishGrantsResponse, error) {
				return &ownerv1.PublishGrantsResponse{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why}, nil
			}
			w.co.answerGrants.Store(&answer)
		}, map[string]int{"web1": 0, "web2": 1}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, _ := serverWorld(t, "")
			tc.refuse(w)
			if _, err := w.publisher().PublishWithHashes(t.Context()); err == nil {
				t.Fatal("the publish succeeded against a service that refuses")
			}
			for server, want := range tc.held {
				if c, _, err := held.Load(w.paths.Owner, tenant, server); err != nil || len(c.Grants) != want {
					t.Errorf("%s: %d documents held (%v), want %d", server, len(c.Grants), err, want)
				}
			}
		})
	}
}

func TestAKeepWhosePruneFailsSaysTheDocumentsAreHeld(t *testing.T) {
	t.Parallel()
	w, _ := serverWorld(t, "")
	stuck := filepath.Join(w.paths.Owner, "held", "grants", "web1", ".1.json.tmp-1", "inside")
	if err := os.MkdirAll(filepath.Dir(stuck), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stuck, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.publisher().PublishWithHashes(t.Context()); err != nil {
		t.Fatalf("publish: %v", err)
	}
	c, _, err := held.Load(w.paths.Owner, tenant, "web1")
	if strings.Count(w.out.String(), "the store could not be pruned") != 1 || strings.Contains(w.out.String(), "can't deliver") || err != nil || len(c.Grants) != 1 {
		t.Errorf("the owner was told:\n%s\nand web1 holds %d documents (%v), want 1 line about the prune, no line that push can't deliver, and the document held", w.out, len(c.Grants), err)
	}
}
