//go:build unix

package report

import (
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
	"github.com/tilism-labs/tilism-access/pkg/hostreport"
)

type fakeOutbox struct {
	nextTS    int64
	nonce     string
	appliedTS int64
	applied   []byte
	written   []written
}

type written struct {
	dir   string
	seq   uint64
	bytes []byte
}

func (o *fakeOutbox) NextTS(int64) int64 { return o.nextTS }

func (o *fakeOutbox) WriteApplied(report []byte, nonce string, ts int64) error {
	o.applied, o.nonce, o.appliedTS = report, nonce, ts
	return nil
}

func (o *fakeOutbox) WriteLogins(seq uint64, report []byte) error {
	o.written = append(o.written, written{"logins", seq, report})
	return nil
}

func (o *fakeOutbox) WriteClaims(seq uint64, report []byte) error {
	o.written = append(o.written, written{"claims", seq, report})
	return nil
}

func sealer(namespace string, _ []byte) ([]byte, error) {
	return []byte("sig:" + namespace), nil
}

func TestPublisherWritesTheAppliedReportWithItsNonceAndTheSpoolsNextTS(t *testing.T) {
	out := &fakeOutbox{nextTS: 1_700_000_101}
	if err := (Publisher{out, sealer}).Applied(baseApplied(t), time.Unix(1_700_000_100, 0)); err != nil {
		t.Fatal(err)
	}
	payload, ok := cutNamespace(out.applied, hostreport.NamespaceApplied)
	if !ok {
		t.Fatalf("the applied report was sealed as %q", out.applied)
	}
	r, err := hostreport.DecodeApplied(payload)
	if err != nil || r.Nonce != out.nonce || r.TS != 1_700_000_101 || out.appliedTS != 1_700_000_101 {
		t.Errorf("report nonce %q and ts %d, written with nonce %q and ts %d, %v; want the same pair, at the spool's next ts", r.Nonce, r.TS, out.nonce, out.appliedTS, err)
	}
}

// A login report and a claim report are signed in their own namespaces and written to their own directories, so a claim
// cannot be replayed as a login.
func TestPublisherLoginLogSignsAndFilesEachReportKindApart(t *testing.T) {
	for _, c := range []struct {
		name      string
		built     Built
		want      []written
		namespace string
	}{
		{"a login report goes to logins under its seq, in the login namespace", Built{Payload: []byte("report"), Seq: 4},
			[]written{{"logins", 4, nil}}, hostreport.NamespaceLogins},
		{"a claim report goes to claims under its seq, in the claim namespace", Built{Payload: []byte("report"), Seq: 2, Claims: true},
			[]written{{"claims", 2, nil}}, hostreport.NamespaceClaims},
		{"nothing to send writes nothing", Built{}, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := &fakeOutbox{}
			if err := (Publisher{out, sealer}).LoginLog(c.built); err != nil {
				t.Fatal(err)
			}
			if len(out.written) != len(c.want) {
				t.Fatalf("wrote %+v; want %d file", out.written, len(c.want))
			}
			for i, w := range out.written {
				payload, ok := cutNamespace(w.bytes, c.namespace)
				if w.dir != c.want[i].dir || w.seq != c.want[i].seq || !ok || string(payload) != "report" {
					t.Errorf("wrote %s/%d as %q; want %s/%d signed in %s", w.dir, w.seq, w.bytes, c.want[i].dir, c.want[i].seq, c.namespace)
				}
			}
		})
	}
}

func cutNamespace(b []byte, namespace string) ([]byte, bool) {
	s, err := wire.ParseSealed(b)
	if err != nil || string(s.Sig) != "sig:"+namespace {
		return nil, false
	}
	return s.Payload, true
}
