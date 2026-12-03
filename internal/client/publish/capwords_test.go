package publish

import (
	"reflect"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/client/changes"
	"github.com/tilism-labs/tilism-access/internal/client/held"
	"github.com/tilism-labs/tilism-access/internal/enroltest"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const (
	roomAgent       = "the room for agent records"
	roomOwnerMeets  = "the room for owner records that meet admin_threshold"
	roomOwnerNot    = "the room for owner records that don't meet admin_threshold"
	roomOwnerEither = "the room for owner records, which is the one"
	roomUnknown     = "the room for this record's role"
	keyShare        = "the share of that room for the key that signed the record"
	serverTotal     = "the total of records on the server"
)

func limitsTold(t *testing.T, told string) [][]string {
	t.Helper()
	var texts [][]string
	for _, text := range strings.Split(told, "Tilism Access can't see which limit is full.")[1:] {
		named, _, _ := strings.Cut(text, " may be full")
		if !strings.Contains(text, "is spent, or that an owner's retire ends.") {
			t.Fatalf("the text after %q does not say what frees a limit", named)
		}
		var limits []string
		for _, limit := range []string{roomAgent, roomOwnerMeets, roomOwnerNot, roomOwnerEither, roomUnknown, keyShare, serverTotal} {
			if strings.Contains(named, limit) {
				limits = append(limits, limit)
			}
		}
		texts = append(texts, limits)
	}
	return texts
}

func refuseAll(why ownerv1.Refusal) func([]*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
	return func(entries []*commonv1.Entry) (*ownerv1.OwnerServicePostRecordsResponse, error) {
		resp := &ownerv1.OwnerServicePostRecordsResponse{}
		for range entries {
			resp.Results = append(resp.Results, &ownerv1.RecordResult{Verdict: ownerv1.UploadVerdict_UPLOAD_VERDICT_REFUSED, Refusal: &why})
		}
		return resp, nil
	}
}

func (w *world) holdRecordBy(t *testing.T, kind bundle.Kind, namespace, role string, add bool, n int) {
	t.Helper()
	rev := bundle.Revocation{Tenant: tenant, Role: role, Scope: "tenant", TS: 1}
	if add {
		rev.Add = bundle.NewList(bundle.Target{Key: keyLineOf(t)})
	} else {
		rev.Retire = bundle.NewList(bundle.RecordID([]byte("a record")))
	}
	_, raw, err := bundle.NewRevocationDraft(kind, rev)
	if err != nil {
		t.Fatal(err)
	}
	e := &commonv1.Entry{Object: raw}
	for range n {
		sig, err := sshsig.Sign(enroltest.NewSigner(t), namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		e.Sigs = append(e.Sigs, sig)
	}
	if err := held.KeepRecord(w.paths.Owner, e); err != nil {
		t.Fatal(err)
	}
}

func TestACapRefusalNamesTheLimitsThatMayBeFull(t *testing.T) {
	t.Parallel()
	revoking := func(edit ...func(*policydoc.Doc)) func(t *testing.T) string {
		return func(t *testing.T) string {
			w := newRevokeWorld(t, edit...)
			f := refuseAll(ownerv1.Refusal_REFUSAL_CAP)
			w.co.answerRecords.Store(&f)
			err := w.publisher().RevokeAgent(t.Context(), botName)
			if err == nil {
				t.Fatal("RevokeAgent succeeded against a service that refuses every record")
			}
			return w.out.String() + "\n" + err.Error()
		}
	}
	holding := func(why ownerv1.Refusal, kind bundle.Kind, namespace, role string, add bool, signers int) func(t *testing.T) string {
		return func(t *testing.T) string {
			w := publishedWorld(t)
			w.holdRecordBy(t, kind, namespace, role, add, signers)
			f := refuseAll(why)
			w.co.answerRecords.Store(&f)
			if err := w.publish(t); err != nil {
				t.Fatalf("publish: %v", err)
			}
			return w.out.String()
		}
	}
	holdingAgent := func(signers int) func(t *testing.T) string {
		return holding(ownerv1.Refusal_REFUSAL_CAP, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, "agent", true, signers)
	}
	holdingOwner := func(add bool) func(t *testing.T) string {
		return holding(ownerv1.Refusal_REFUSAL_CAP, bundle.KindRevokeOwner, bundle.NamespaceRevokeOwner, "owner", add, 1)
	}
	carrying := func(agentRecord bool) func(t *testing.T) string {
		return func(t *testing.T) string {
			w, _ := keptWith(t, 1)
			if agentRecord {
				kept := w.keptChange(t)
				rev := bundle.Revocation{Tenant: tenant, Role: "agent", Scope: "tenant", TS: 1, Add: bundle.NewList(bundle.Target{Key: keyLineOf(t)})}
				kept.Records = []changes.Record{{Entry: w.signedBy(t, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, rev, w.mac)}}
				if err := writeChange(t.Context(), w.storeFile(), kept); err != nil {
					t.Fatal(err)
				}
			}
			f := refuseAll(ownerv1.Refusal_REFUSAL_CAP)
			w.co.answerRecords.Store(&f)
			err := w.publish(t)
			if err == nil {
				t.Fatal("the publish succeeded against a service that refuses every record")
			}
			return w.out.String() + "\n" + err.Error()
		}
	}
	tests := []struct {
		name string
		run  func(t *testing.T) string
		want [][]string
	}{
		{"an agent record that 1 key signed, and the owner record that meets admin_threshold", revoking(),
			[][]string{{roomAgent, keyShare}, {roomOwnerMeets}}},
		{"an owner record that adds and does not meet admin_threshold", revoking(func(d *policydoc.Doc) { d.AdminThreshold = 2 }),
			[][]string{{roomAgent, keyShare}, {roomOwnerNot, serverTotal}}},
		{"an agent record that 2 keys signed", holdingAgent(2), [][]string{{roomAgent}}},
		{"an owner record that adds, held while the threshold is not known", holdingOwner(true), [][]string{{roomOwnerEither, serverTotal}}},
		{"an owner record with no add, held while the threshold is not known", holdingOwner(false), [][]string{{roomOwnerEither}}},
		{"a record with no signature, which reads as neither an owner's nor an agent's", holdingAgent(0), [][]string{{roomUnknown, serverTotal}}},
		{"an owner record that a dropped key's carry signs again", carrying(false), [][]string{{roomOwnerMeets}}},
		{"a carried record that can't be described", carrying(true), [][]string{{roomAgent, keyShare}}},
		{"a refusal for another reason", holding(ownerv1.Refusal_REFUSAL_QUORUM, bundle.KindRevokeAgent, bundle.NamespaceRevokeAgent, "agent", true, 1), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := limitsTold(t, tc.run(t)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("the owner was told of the limits %q, want %q", got, tc.want)
			}
		})
	}
}
