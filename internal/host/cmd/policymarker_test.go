//go:build unix

package cmd

import (
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool"
)

func TestAnchorPolicyDropsThePolicyMarkerStagedFilesAndPolicyJSON(t *testing.T) {
	r := newRig(t).enrolled(testTenant)
	marker, held := r.path("state", policyMarkerFile), r.path("outbox", spool.PolicyName)
	staged, grants := r.path("inbox", spool.PolicyPrefix+"0011223344556677"), r.path("inbox", "8899aabbccddeeff")
	r.write(marker, `{"head":7}`)
	r.write(held, "policy.json of the old record")
	r.write(staged, "a marker that sync staged before the anchor")
	r.write(grants, "a grants document")
	if code := r.run(policyAnchorAt(t, 3, policyHashA), "anchor-policy"); code != exitOK {
		t.Fatalf("anchor-policy exited %d: %s", code, r.errOut.String())
	}
	if r.read(marker) != "" || r.read(held) != "" || r.read(staged) != "" || r.read(grants) == "" {
		t.Errorf("after anchor-policy the marker is %q, policy.json %q, the staged policy file %q and the grants file %q; want only the grants file",
			r.read(marker), r.read(held), r.read(staged), r.read(grants))
	}
}

func TestStatusSaysWhenTheCoordinatorForksTheFollowersVersion(t *testing.T) {
	for _, c := range []struct {
		name   string
		marker string
		note   string
	}{
		{"a forked marker", `{"forked":true,"head":7}`, "serves another document as the policy version"},
		{"a marker that is not forked", `{"head":7}`, ""},
		{"no marker", "", ""},
		{"a marker that cannot be read", "{", "could not tell whether this server's policy follower is forked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t).enrolled(testTenant)
			if c.marker != "" {
				r.write(r.path("state", policyMarkerFile), c.marker)
			}
			code := r.run("", "status")
			noted := strings.Contains(r.errOut.String(), "policy")
			switch {
			case code != exitOK:
				t.Errorf("status exited %d (%s), want 0 and the report", code, r.errOut.String())
			case c.note == "" && noted:
				t.Errorf("status said %q, want no note about the policy", r.errOut.String())
			case c.note != "" && !strings.Contains(r.errOut.String(), c.note):
				t.Errorf("status said %q, want it to say %q", r.errOut.String(), c.note)
			}
		})
	}
}
