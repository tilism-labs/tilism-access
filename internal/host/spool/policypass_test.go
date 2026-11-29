//go:build unix

package spool

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/host/spool/wire"
)

func TestTheFirstPassLeavesPolicyFilesForTheSecond(t *testing.T) {
	f := newFixture(t)
	policy := PolicyPrefix + "0123"
	f.puts(t, 1)
	write(t, f.path("inbox", policy), policyFile(t, 3))
	s := f.open(t)
	first, err := s.Drain(build)
	if err != nil || len(first.Items) != 1 || first.Items[0].Kind != wire.KindGrants || len(first.Refused) != 0 || !slices.Equal(f.names(t, "inbox"), []string{policy}) {
		t.Fatalf("Drain read %d items and refused %v with %v, leaving %v; want the grants file only and the policy file in place", len(first.Items), first.Refused, err, f.names(t, "inbox"))
	}
	write(t, f.path("inbox", "plain"), envelope(t, build))
	second, err := s.DrainPolicy(build)
	if err != nil || len(second.Items) != 1 || second.Items[0].Kind != wire.KindPolicy || second.Items[0].Version != 3 || len(second.Refused) != 0 || !slices.Equal(f.names(t, "inbox"), []string{"plain"}) {
		t.Errorf("DrainPolicy read %d items and refused %v with %v, leaving %v; want the policy file only, removed, and the plain file in place", len(second.Items), second.Refused, err, f.names(t, "inbox"))
	}
}

func TestOnlyTheRequestPassReadsRequestFiles(t *testing.T) {
	f := newFixture(t)
	request := RequestPrefix + "0123"
	f.puts(t, 1)
	write(t, f.path("inbox", PolicyPrefix+"0123"), policyFile(t, 3))
	write(t, f.path("inbox", request), requestFile(t))
	s := f.open(t)
	for _, c := range []struct {
		name string
		pass func(string) (Result, error)
	}{{"Drain", s.Drain}, {"DrainPolicy", s.DrainPolicy}} {
		if r, err := c.pass(build); err != nil || len(r.Refused) != 0 || !slices.Contains(f.names(t, "inbox"), request) {
			t.Fatalf("%s read the request file in the first 2 passes: refused %v with %v, leaving %v; want it left in place", c.name, r.Refused, err, f.names(t, "inbox"))
		}
	}
	r, err := s.DrainRequests(build)
	if err != nil || len(r.Items) != 1 || r.Items[0].Kind != wire.KindRequest || len(r.Refused) != 0 || len(f.names(t, "inbox")) != 0 {
		t.Errorf("DrainRequests read %d items and refused %v with %v, leaving %v; want the request file only, removed", len(r.Items), r.Refused, err, f.names(t, "inbox"))
	}
}

func TestTheRequestPassReadsAtMost32Files(t *testing.T) {
	f := newFixture(t)
	for i := range 33 {
		write(t, f.path("inbox", fmt.Sprintf("%s%02d", RequestPrefix, i)), requestFile(t))
	}
	r, err := f.open(t).DrainRequests(build)
	if err != nil || len(r.Items) != 32 || r.Unread != 1 || len(r.Refused) != 0 || len(f.names(t, "inbox")) != 0 {
		t.Errorf("DrainRequests read %d request files with %v, %d unread and %v refused, leaving %v; want 32, 1 unread and the inbox empty",
			len(r.Items), err, r.Unread, r.Refused, f.names(t, "inbox"))
	}
}

func TestEachPassRefusesTheKindsOfTheOther(t *testing.T) {
	grants := wire.Envelope{Build: build, Kind: wire.KindGrants, Object: []byte("o"), Sigs: [][]byte{[]byte("s")}}
	request := wire.Envelope{Build: build, Kind: wire.KindRequest, Object: []byte("o"), Sigs: [][]byte{[]byte("s")}}
	for _, c := range []struct {
		name string
		file string
		e    wire.Envelope
		pass func(*Spool, string) (Result, error)
	}{
		{"a grants file under the policy prefix", PolicyPrefix + "x", grants, (*Spool).DrainPolicy},
		{"a revocation file under the policy prefix", PolicyPrefix + "x", wire.Envelope{Build: build, Kind: wire.KindRevocation, Object: []byte("o")}, (*Spool).DrainPolicy},
		{"a sync file under the policy prefix", PolicyPrefix + "x", wire.Envelope{Build: build, Kind: wire.KindSync, Object: []byte("p"), Sigs: [][]byte{[]byte("s")}}, (*Spool).DrainPolicy},
		{"a policy file under a plain name", "x", wire.Envelope{Build: build, Kind: wire.KindPolicy, Object: []byte("o"), Version: 1}, (*Spool).Drain},
		{"a marker under a plain name", "x", wire.Envelope{Build: build, Kind: wire.KindMarker, Head: 1}, (*Spool).Drain},
		{"a grants file under the request prefix", RequestPrefix + "x", grants, (*Spool).DrainRequests},
		{"a request file under a plain name", "x", request, (*Spool).Drain},
		{"a request file under the policy prefix", PolicyPrefix + "x", request, (*Spool).DrainPolicy},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			write(t, f.path("inbox", c.file), encoded(t, c.e))
			r, err := c.pass(f.open(t), build)
			if want := map[Reason]int{RefusedKind: 1}; err != nil || !maps.Equal(r.Refused, want) || len(r.Items) != 0 || len(f.names(t, "inbox")) != 0 {
				t.Errorf("Refused[kind] = %d with %v, %d items and %v left; want %v, none, and the inbox empty", r.Refused[RefusedKind], err, len(r.Items), f.names(t, "inbox"), want)
			}
		})
	}
}

func TestThePolicyPassRefusesMoreThanItsBudget(t *testing.T) {
	zeros := func(t *testing.T, f *fixture, name string, size int) {
		t.Helper()
		write(t, f.path("inbox", name), nil)
		if err := os.Truncate(f.path("inbox", name), int64(size)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name    string
		setup   func(t *testing.T, f *fixture)
		items   int
		refused map[Reason]int
		unread  int
	}{
		{"2 policy files and a marker are all read", func(t *testing.T, f *fixture) {
			write(t, f.path("inbox", PolicyPrefix+"a"), policyFile(t, 1))
			write(t, f.path("inbox", PolicyPrefix+"b"), policyFile(t, 2))
			write(t, f.path("inbox", PolicyPrefix+"c"), markerFile(t, 2))
		}, 3, map[Reason]int{}, 0},
		{"3 policy files are all refused", func(t *testing.T, f *fixture) {
			for i, n := range []string{"a", "b", "c"} {
				write(t, f.path("inbox", PolicyPrefix+n), policyFile(t, uint64(i+1)))
			}
		}, 0, map[Reason]int{RefusedKind: 3}, 0},
		{"2 policy files of 1 version are both refused", func(t *testing.T, f *fixture) {
			write(t, f.path("inbox", PolicyPrefix+"a"), policyFile(t, 5))
			write(t, f.path("inbox", PolicyPrefix+"b"), policyFile(t, 5))
			write(t, f.path("inbox", PolicyPrefix+"c"), markerFile(t, 5))
		}, 1, map[Reason]int{RefusedKind: 2}, 0},
		{"2 markers are both refused", func(t *testing.T, f *fixture) {
			write(t, f.path("inbox", PolicyPrefix+"a"), markerFile(t, 1))
			write(t, f.path("inbox", PolicyPrefix+"b"), markerFile(t, 2))
			write(t, f.path("inbox", PolicyPrefix+"c"), policyFile(t, 1))
		}, 1, map[Reason]int{RefusedKind: 2}, 0},
		{"2 policy files and 2 markers past the cap are all refused", func(t *testing.T, f *fixture) {
			write(t, f.path("inbox", PolicyPrefix+"a"), policyFile(t, 1))
			write(t, f.path("inbox", PolicyPrefix+"b"), policyFile(t, 2))
			write(t, f.path("inbox", PolicyPrefix+"c"), markerFile(t, 1))
			write(t, f.path("inbox", PolicyPrefix+"d"), markerFile(t, 2))
		}, 0, map[Reason]int{RefusedKind: 3}, 1},
		{"a file over the policy cap is refused as size", func(t *testing.T, f *fixture) {
			zeros(t, f, PolicyPrefix+"a", wire.PolicyCap+1)
		}, 0, map[Reason]int{RefusedSize: 1}, 0},
		{"a file that the byte budget has no room for is removed unread", func(t *testing.T, f *fixture) {
			for _, n := range []string{"a", "b", "c"} {
				zeros(t, f, PolicyPrefix+n, wire.PolicyCap)
			}
		}, 0, map[Reason]int{RefusedEnvelope: 2}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			c.setup(t, f)
			r, err := f.open(t).DrainPolicy(build)
			if err != nil || len(r.Items) != c.items || !maps.Equal(r.Refused, c.refused) || r.Unread != c.unread || len(f.names(t, "inbox")) != 0 {
				t.Errorf("kept %d items, refused %v, %d unread, %v, %d entries remain; want %d, %v, %d and the inbox empty",
					len(r.Items), r.Refused, r.Unread, err, len(f.names(t, "inbox")), c.items, c.refused, c.unread)
			}
		})
	}
}

func TestThePolicyPassRefusesEveryItemWhenTheListingWasCut(t *testing.T) {
	r := Result{Refused: map[Reason]int{}, More: true, Items: []wire.Envelope{
		{Kind: wire.KindPolicy, Version: 1}, {Kind: wire.KindMarker, Head: 1},
	}}
	refuseExcessPolicy(&r)
	if want := map[Reason]int{RefusedKind: 2}; len(r.Items) != 0 || !maps.Equal(r.Refused, want) {
		t.Errorf("a cut listing kept %d items and refused %v, want none kept and %v", len(r.Items), r.Refused, want)
	}
}
