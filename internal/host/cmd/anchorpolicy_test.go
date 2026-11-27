//go:build unix

package cmd

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/hostanchor"
	"github.com/tilism-labs/tilism-access/internal/hostanswer"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

var (
	policyHashA = "sha256:" + strings.Repeat("a", 64)
	policyHashB = "sha256:" + strings.Repeat("b", 64)
)

func policyAnchorAt(t *testing.T, version uint64, hash string) string {
	t.Helper()
	b, err := hostanchor.EncodePolicyAnchor(policydoc.Anchor{Keys: []string{keyLine(pubKey(t, "admin"))}, Threshold: 1, Version: version, Hash: hash})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func rawPolicyAnchor(t *testing.T, threshold uint64, version uint64, hash string) string {
	t.Helper()
	return fmt.Sprintf(`{"admin_keys":[%q],"hash":%q,"threshold":%d,"version":%d}`, keyLine(pubKey(t, "admin")), hash, threshold, version)
}

func (r *rig) answeredPolicy() (hostanswer.PolicyAnchored, error) {
	return hostanswer.DecodePolicyAnchored(r.out.Bytes())
}

func TestAnchorPolicyAnswersWithTheRecordItReadBack(t *testing.T) {
	file := func(r *rig) string { return r.path("state", followerFile) }
	for _, c := range []struct {
		name  string
		first bool
		lost  bool
		code  int
		want  hostanswer.PolicyAnchored
	}{
		{"an anchor on an enrolled host", false, false, exitOK, hostanswer.PolicyAnchored{Hash: policyHashB, V: 1, Version: 4}},
		{"a newer anchor over a record", true, false, exitOK, hostanswer.PolicyAnchored{Hash: policyHashB, V: 1, Version: 4}},
		{"a write that is lost on a host with no record", false, true, exitFail, hostanswer.PolicyAnchored{}},
		{"a write that is lost over a record", true, true, exitOK, hostanswer.PolicyAnchored{Hash: policyHashA, V: 1, Version: 3}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			if c.first {
				if code := r.run(policyAnchorAt(t, 3, policyHashA), "anchor-policy"); code != exitOK {
					t.Fatalf("the first anchor-policy exited %d: %s", code, r.errOut.String())
				}
			}
			if c.lost {
				r.lostWrite = file(r)
			}
			code := r.run(policyAnchorAt(t, 4, policyHashB), "anchor-policy")
			got, err := r.answeredPolicy()
			switch {
			case code != c.code:
				t.Errorf("exited %d (%s), want %d", code, r.errOut.String(), c.code)
			case c.code == exitOK && (err != nil || got != c.want):
				t.Errorf("printed %q, which decodes to %+v, %v; want %+v", r.out.String(), got, err, c.want)
			case c.code != exitOK && r.out.Len() != 0:
				t.Errorf("a failed run printed %q, want no answer", r.out.String())
			}
		})
	}
}

func TestAnchorPolicyRefusesAndLeavesTheRecordAsItWas(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(r *rig)
		stdin func(t *testing.T) string
		why   string
	}{
		{"a threshold that no quorum can meet", func(r *rig) { r.enrolled(testTenant) },
			func(t *testing.T) string { return rawPolicyAnchor(t, 0, 3, policyHashA) }, "threshold"},
		{"an anchor that names no document", func(r *rig) { r.enrolled(testTenant) },
			func(t *testing.T) string { return rawPolicyAnchor(t, 1, 0, "") }, "names no document"},
		{"a host that is not enrolled", func(*rig) {},
			func(t *testing.T) string { return policyAnchorAt(t, 3, policyHashA) }, "not enrolled"},
		{"a host that is rolled back", func(r *rig) { r.enrolled(testTenant).write(r.path("state", "rolled-back.json"), "{}") },
			func(t *testing.T) string { return policyAnchorAt(t, 3, policyHashA) }, "rolled back"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.setup(r)
			before := r.read(r.path("state", followerFile))
			if code := r.run(c.stdin(t), "anchor-policy"); code != exitFail || !strings.Contains(r.errOut.String(), c.why) || r.out.Len() != 0 {
				t.Errorf("anchor-policy exited %d with %q and printed %q; want 1, %q and no answer", code, r.errOut.String(), r.out.String(), c.why)
			}
			if after := r.read(r.path("state", followerFile)); after != before {
				t.Errorf("the refused run changed follower.json from %q to %q", before, after)
			}
		})
	}
}
