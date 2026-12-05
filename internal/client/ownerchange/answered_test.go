package ownerchange

import (
	"crypto/ed25519"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	ownerv1 "github.com/tilism-labs/tilism-access/pkg/proto/owner/v1"
)

func keyOf(t *testing.T, n byte) (line, fp string) {
	t.Helper()
	seed := sha256.Sum256([]byte{'k', n})
	k, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), ssh.FingerprintSHA256(k)
}

func event(kind ownerv1.ActivityKind, actor, subject, detail string, at time.Time) *ownerv1.ActivityEvent {
	return &ownerv1.ActivityEvent{At: uint64(at.Unix()), Kind: kind, Actor: actor, Subject: subject, Detail: &detail} //nolint:gosec // G115: a test time after 1970
}

func TestAnswerTakesEachEndFromItsOwnSource(t *testing.T) {
	t.Parallel()
	c, err := Parse(listed(give, func(c *ownerv1.OwnerChange) { c.On = []string{"db1"} }))
	if err != nil {
		t.Fatal(err)
	}
	adminLine, adminFP := keyOf(t, 1)
	readLine, readFP := keyOf(t, 2)
	keyed := func(d policydoc.Doc) policydoc.Doc {
		d.AdminKeys = policydoc.NewList(policydoc.AdminKey{Key: adminLine, Label: "phone", Kind: "device"})
		d.ReadKeys = policydoc.NewList(policydoc.ReadKey{Key: readLine, Device: "phone"})
		return d
	}
	published := asked.Add(time.Minute)
	without := Head{Doc: keyed(head(t)), PublishedAt: published, Signer: "laptop"}
	with := Head{Doc: keyed(head(t, policydoc.Grant{Who: "bot", As: "deploy", On: "web1"}, policydoc.Grant{Who: "bot", As: "deploy", On: "db1"})),
		PublishedAt: published, Signer: "laptop"}
	unpublished := with
	unpublished.PublishedAt = time.Time{}
	before := with
	before.PublishedAt = asked.Add(-time.Hour)
	heldAt := asked.Add(30 * time.Second)
	at := asked.Add(2 * time.Minute)
	now := c.ExpiresAt().Add(time.Second)
	denied := func(actor, detail string) []*ownerv1.ActivityEvent {
		return []*ownerv1.ActivityEvent{event(ownerv1.ActivityKind_ACTIVITY_KIND_OWNER_CHANGE_DENIED, actor, c.ID, detail, at)}
	}
	future := denied("owner", "by "+adminFP)
	future[0].At = 1<<53 - 1
	tests := []struct {
		name   string
		events []*ownerv1.ActivityEvent
		head   Head
		want   Ended
	}{
		{"a head that holds it", nil, with, Ended{End: EndApproved, At: published, Device: "laptop"}},
		{"a head that holds it, with no row of its publish", nil, unpublished, Ended{End: EndApproved, At: heldAt, Device: "laptop"}},
		{"a head published before the ask that holds it", nil, before, Ended{End: EndApproved, At: asked, Device: "laptop"}},
		{"a denial row past the read", future, without, Ended{End: EndDenied, At: now, Device: "phone"}},
		{"a denial row before a head that holds it", denied("owner", "by "+adminFP), with, Ended{End: EndDenied, At: at, Device: "phone"}},
		{"an owner's denial by a read key, with more parts", denied("owner", "by "+readFP+", from the app"), without, Ended{End: EndDenied, At: at, Device: "phone"}},
		{"the Console's denial", denied("console", "by "+sessionKey), without, Ended{End: EndDenied, At: at, Console: true, SessionKey: sessionKey}},
		{"a detail with no by", denied("owner", adminFP), without, Ended{End: EndDenied, At: at}},
		{"a detail cut inside the key", denied("owner", "by "+adminFP[:20]), without, Ended{End: EndDenied, At: at}},
		{"a denial row of another change, and a head that lacks it", []*ownerv1.ActivityEvent{
			event(ownerv1.ActivityKind_ACTIVITY_KIND_OWNER_CHANGE_DENIED, "owner", "o-ffeeddccbbaa99887766554433221100", "by "+adminFP, at),
		}, without, Ended{End: EndExpired, At: c.ExpiresAt()}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, ok := Answer(Seen{Change: c, HeldAt: heldAt}, tc.events, tc.head, now); !ok || got != tc.want {
				t.Errorf("Answer = %+v, %v, want %+v", got, ok, tc.want)
			}
		})
	}
}

func TestSignInOfReadsTheDetailBySpecRow18(t *testing.T) {
	t.Parallel()
	const id = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name   string
		detail string
		want   SignIn
		ok     bool
	}{
		{"a passkey label with a comma and the words before an ID", "passkey Work, method 1, method " + id, SignIn{Method: "passkey", Identity: "Work, method 1", MethodID: id}, true},
		{"a method with no identity", "google, method " + id, SignIn{Method: "google", MethodID: id}, true},
		{"a detail with no ID", "github @octocat", SignIn{}, false},
		{"a passkey label of 65 bytes", "passkey " + strings.Repeat("a", 65) + ", method " + id, SignIn{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, ok := SignInOf(tc.detail); got != tc.want || ok != tc.ok {
				t.Errorf("SignInOf(%q) = %+v, %v, want %+v, %v", tc.detail, got, ok, tc.want, tc.ok)
			}
		})
	}
}
