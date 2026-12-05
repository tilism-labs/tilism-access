package recovery

import (
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
)

func TestNotKeptListsEachKeyOfThePolicyThatNoBaseKeeps(t *testing.T) {
	p := newPeople(t)
	spare := Key{Kind: Admin, Line: lineOf(p.tablet.PublicKey()), Name: "spare"}
	laptop := Key{Kind: Admin, Line: lineOf(p.laptop.PublicKey()), Name: "laptop"}
	anchor := p.first()
	withSpare := anchor
	withSpare.AdminKeys = policydoc.NewList(admin(p.phone, "phone"), admin(p.laptop, "laptop"), admin(p.tablet, "spare"))
	own := Device{Admin: lineOf(p.phone.PublicKey()), Read: lineOf(p.phoneRead.PublicKey())}
	tests := []struct {
		name   string
		policy policydoc.Doc
		h      History
		base   Base
		want   []Key
	}{
		{"a policy that changes no key since the base", anchor, History{Anchor: 1, Head: 2, Steps: []Step{{Version: 2}}},
			Base{Version: 2, Reached: 1}, nil},
		{"a key that a version after the base added", withSpare,
			History{Anchor: 1, Head: 3, Steps: []Step{{Version: 2}, {Version: 3, Added: []Key{spare}}}},
			Base{Version: 2, Reached: 1}, []Key{spare}},
		{"a chain that does not reach version 1", anchor, History{Anchor: 3, Head: 3}, Base{Reached: 3}, []Key{laptop}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.h.base = idSet(keysOf(anchor))
			if got := NotKept(tc.policy, tc.h, tc.base, own); !slices.Equal(got, tc.want) {
				t.Errorf("NotKept = %v, want %v", got, tc.want)
			}
		})
	}
}
