package publish

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/enrol"
	"github.com/tilism-labs/tilism-access/internal/client/hosts"
	"github.com/tilism-labs/tilism-access/internal/hostanchor"
)

var errReach = errors.New("the reach failed")

type fakeReach struct {
	key, hostPub, report ssh.PublicKey
	fail                 string
	calls                []string
}

func (f *fakeReach) call(method string) error {
	f.calls = append(f.calls, method)
	if method == f.fail {
		return errReach
	}
	return nil
}

func (f *fakeReach) readKey(context.Context, bool) (hosts.Seen, error) {
	if err := f.call("readKey"); err != nil {
		return hosts.Seen{}, err
	}
	return hosts.Seen{Key: f.key, KnownHosts: hosts.KnownHostsAbsent, Fingerprint: ssh.FingerprintSHA256(f.key)}, nil
}

func (f *fakeReach) enrol(context.Context, ssh.PublicKey, hostanchor.Anchor) (hostanchor.Enrolled, error) {
	if err := f.call("enrol"); err != nil {
		return hostanchor.Enrolled{}, err
	}
	return hostanchor.Enrolled{HostPub: f.hostPub, ReportPub: f.report, RootLogin: hostanchor.RootDirect, KRLListing: true}, nil
}

func (f *fakeReach) nudge(context.Context) { _ = f.call("nudge") }

func (f *fakeReach) close() error { return f.call("close") }

func TestTheEnrolmentCoreCallsItsReachInOrderAndReturnsItsFailure(t *testing.T) {
	for _, tc := range []struct {
		name, fail, answer string
		otherHostPub       bool
		calls              []string
		want               error
	}{
		{name: "a readKey that fails", fail: "readKey", answer: "\n", calls: []string{"readKey"}, want: errReach},
		{name: "a typed fingerprint of another key, and a close that fails", fail: "close", answer: "SHA256:" + strings.Repeat("A", 43) + "\n",
			calls: []string{"readKey", "close"}, want: errReach},
		{name: "an enrol that fails", fail: "enrol", answer: "\n", calls: []string{"readKey", "enrol", "close"}, want: errReach},
		{name: "an answer with another host key than the pin", answer: "\n", otherHostPub: true,
			calls: []string{"readKey", "enrol", "close"}, want: enrol.ErrHostPubNotPin},
		{name: "a close that fails", fail: "close", answer: "\n", calls: []string{"readKey", "enrol", "nudge", "close"}, want: errReach},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAddWorld(t)
			a.admin.In = strings.NewReader(tc.answer)
			ad := &addition{p: a.publisher(), a: a.args(t)}
			if err := ad.readLocally(); err != nil {
				t.Fatal(err)
			}
			key := a.host.HostKey.PublicKey()
			r := &fakeReach{key: key, hostPub: key, report: a.report.PublicKey(), fail: tc.fail}
			if tc.otherHostPub {
				other, _ := ed25519Signer(t)
				r.hostPub = other.PublicKey()
			}
			if err := ad.enrolOver(t.Context(), r); !errors.Is(err, tc.want) || !slices.Equal(r.calls, tc.calls) {
				t.Errorf("the core called %v and returned %v, want %v and %v", r.calls, err, tc.calls, tc.want)
			}
		})
	}
}
