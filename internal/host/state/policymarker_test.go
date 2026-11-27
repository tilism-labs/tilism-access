package state

import (
	"testing"
)

func TestThePolicyMarkerAllowsSigningOnlyAtOrPastItsHead(t *testing.T) {
	for _, c := range []struct {
		name   string
		marker PolicyMarker
		held   uint64
		want   bool
	}{
		{"a marker with no head", PolicyMarker{}, 9, false},
		{"gone beside a head, which no file holds", PolicyMarker{Gone: true, Head: 7}, 9, false},
		{"a head above the follower's", PolicyMarker{Head: 8}, 7, false},
		{"forked", PolicyMarker{Head: 7, Forked: true}, 7, false},
		{"a head equal to the follower's", PolicyMarker{Head: 7}, 7, true},
		{"a head below the follower's", PolicyMarker{Head: 6}, 7, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := c.marker.Allows(c.held); got != c.want {
				t.Errorf("%+v.Allows(%d) = %v, want %v", c.marker, c.held, got, c.want)
			}
		})
	}
}

func TestThePolicyMarkerReadsBackAsItWasWritten(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if _, ok, err := e.store.PolicyMarker(ctx); err != nil || ok {
		t.Fatalf("PolicyMarker on a host with none = ok %v, %v; want false and no error", ok, err)
	}
	for _, c := range []struct {
		marker PolicyMarker
		file   string
	}{
		{PolicyMarker{Head: 8}, `{"head":8}`},
		{PolicyMarker{Gone: true}, `{"gone":true}`},
		{PolicyMarker{Head: 8, Forked: true}, `{"forked":true,"head":8}`},
	} {
		e.must(e.store.SetPolicyMarker(ctx, c.marker))
		got, ok, err := e.open().PolicyMarker(ctx)
		if err != nil || !ok || got != c.marker || string(e.read(policyMarkerName)) != c.file {
			t.Errorf("after writing %+v: read %+v, ok %v, error %v, file %s; want it back as %s", c.marker, got, ok, err, e.read(policyMarkerName), c.file)
		}
	}
	e.must(e.store.DropPolicyMarker(ctx))
	if _, ok, err := e.open().PolicyMarker(ctx); err != nil || ok {
		t.Errorf("PolicyMarker after the drop = ok %v, %v; want false and no error", ok, err)
	}
	e.must(e.store.DropPolicyMarker(ctx))
	if err := e.store.SetPolicyMarker(ctx, PolicyMarker{Gone: true, Head: 3}); err == nil {
		t.Error("SetPolicyMarker took a marker that is gone beside a head, which no reader takes")
	}
}
