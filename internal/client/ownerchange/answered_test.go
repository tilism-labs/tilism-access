package ownerchange

import (
	"testing"
	"time"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func TestAnswerTakesEachEndFromItsOwnSource(t *testing.T) {
	t.Parallel()
	c, err := Parse(listed(give, func(c *ownerv1.OwnerChange) { c.On = []string{"db1"} }))
	if err != nil {
		t.Fatal(err)
	}
	without := head(t)
	with := head(t, policydoc.Grant{Who: "bot", As: "deploy", On: "web1"}, policydoc.Grant{Who: "bot", As: "deploy", On: "db1"})
	before, publish, late := asked.Add(-time.Hour), asked.Add(time.Minute), c.ExpiresAt().Add(time.Second)
	after := c.ExpiresAt().Add(time.Hour)
	denial := &Denial{At: asked.Add(2 * time.Minute), Device: "phone"}
	tests := []struct {
		name   string
		denial *Denial
		chain  []Version
		now    time.Time
		want   Ended
		ok     bool
	}{
		{"a version after the ask that holds it", nil, []Version{{without, before, "phone"}, {with, publish, "laptop"}}, after,
			Ended{End: EndApproved, At: publish, Device: "laptop"}, true},
		{"the version at the ask, which held it already", nil, []Version{{with, before, "phone"}}, after,
			Ended{End: EndApproved, At: asked, Device: "phone"}, true},
		{"a later version that takes it back", nil, []Version{{without, before, "phone"}, {with, publish, "laptop"}, {without, publish.Add(time.Minute), "phone"}}, after,
			Ended{End: EndApproved, At: publish, Device: "laptop"}, true},
		{"a denial row before a later version that holds it", denial, []Version{{without, before, "phone"}, {with, publish.Add(5 * time.Minute), "laptop"}}, after,
			Ended{End: EndDenied, At: denial.At, Device: "phone"}, true},
		{"no version that holds it", nil, []Version{{without, before, "phone"}}, after, Ended{End: EndExpired, At: c.ExpiresAt()}, true},
		{"a version after the expiry that holds it", nil, []Version{{without, before, "phone"}, {with, late, "laptop"}}, after,
			Ended{End: EndExpired, At: c.ExpiresAt()}, true},
		{"nothing before the expiry, which has not come", nil, []Version{{without, before, "phone"}}, c.ExpiresAt(), Ended{}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := Answer(c, tc.denial, tc.chain, tc.now)
			if got != tc.want || ok != tc.ok {
				t.Errorf("Answer = %+v, %v, want %+v, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}
