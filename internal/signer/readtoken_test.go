package signer

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

const anchorTenant = "0b9c7a0e-5d41-4c1e-9a3b-2f6d8e1c4a77"

func deviceToken() string {
	return strings.Join([]string{
		"tlmaccess-device-v1", "desktop", anchorTenant, "https://coordinator.example.test",
		"sha256:" + strings.Repeat("a", 64), strings.Repeat("3f", 16), "b4d83ef6babedd54bd584786f5929e62c4b6db3e691f54eb7271683eb46fd396",
		strings.Repeat("01", 32), "7", "sha256:ab998269d4c3b58714867444408a0f3ace5b0d0cf57a02b8e729d719eb3c1658",
	}, " ")
}

func tokenHelper(t *testing.T, fault string) (s ssh.Signer, state string) {
	t.Helper()
	state = t.TempDir()
	t.Setenv(signertest.StateEnv, state)
	t.Setenv(signertest.TokenEnv, deviceToken())
	s, _ = loadHelper(t, fault)
	return s, state
}

func holdsAnchor(t *testing.T, s ssh.Signer, _ string) {
	t.Helper()
	if _, err := ReadToken(s); err != nil {
		t.Fatal(err)
	}
}

func tookAnchor(t *testing.T, s ssh.Signer, state string) {
	t.Helper()
	holdsAnchor(t, s, state)
	if err := signertest.TakeAnchor(state); err != nil {
		t.Fatal(err)
	}
}

func TestReadTokenTellsTheCallerWhatTheHelperAnswered(t *testing.T) {
	firstPublish := func(t *testing.T, s ssh.Signer, _ string) {
		t.Helper()
		p := publishOf(t, 1)
		if _, err := SignFirstPublish(s, p.Policy, p.KeyList); err != nil {
			t.Fatal(err)
		}
	}
	open := func(sub string) func(*testing.T, ssh.Signer, string) {
		return func(t *testing.T, _ ssh.Signer, state string) {
			t.Helper()
			if err := signertest.Open(state, sub); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, row := range []struct {
		name      string
		fault     string
		setup     func(t *testing.T, s ssh.Signer, state string)
		first     bool
		want      error
		approvals []string
	}{
		{name: "a helper that reads the token from the owner answers it after 1 approval", approvals: []string{"read-token"}},
		{name: "a helper with only a terminal answers unknown command, so the caller asks the owner", fault: signertest.FaultTerminalOnly, want: ErrReadTokenUnsupported},
		{name: "a read-token while another is open is refused before any prompt", setup: open("read-token"), want: ErrTokenRefused},
		{name: "a read-token while a sign-first-publish is open is refused before any prompt", setup: open("sign-first-publish"), want: ErrTokenRefused},
		{name: "a sign-first-publish while a read-token is open is declined before any prompt", setup: open("read-token"), first: true, want: ErrDeclined},
		{name: "a sign-first-publish while an anchor is held is declined before any prompt", setup: holdsAnchor, first: true, want: ErrDeclined, approvals: []string{"read-token"}},
		{name: "a sign-first-publish over a baseline from an anchor is declined before any prompt", setup: tookAnchor, first: true, want: ErrDeclined, approvals: []string{"read-token"}},
		{name: "a helper that exits 0 with no token is at fault, so the caller does not ask for a new invite", fault: signertest.FaultEmptyToken, want: ErrHelperOutput},
		{name: "a read-token over a baseline that no anchor gave is refused", setup: firstPublish, want: ErrTokenRefused, approvals: []string{"sign-first-publish"}},
		{name: "a rerun over a baseline from this token's anchor answers with no comparison", setup: tookAnchor, approvals: []string{"read-token"}},
		{name: "a rerun while this token's anchor is held answers with no comparison", setup: holdsAnchor, approvals: []string{"read-token"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, state := tokenHelper(t, row.fault)
			if row.setup != nil {
				row.setup(t, s, state)
			}
			var got string
			var err error
			if row.first {
				p := publishOf(t, 1)
				_, err = SignFirstPublish(s, p.Policy, p.KeyList)
				assertOnly(t, err, row.want)
			} else {
				got, err = ReadToken(s)
			}
			if !errors.Is(err, row.want) {
				t.Fatalf("got %v, want %v", err, row.want)
			}
			if errors.Is(err, ErrTokenRefused) && errors.Is(err, ErrReadTokenUnsupported) {
				t.Errorf("got %v, which sends the caller both to the owner and to a stop", err)
			}
			if row.want == nil && got != deviceToken() {
				t.Errorf("the answer is not the token that the owner gave the helper (%d bytes)", len(got))
			}
			if row.want != nil && got != "" {
				t.Errorf("a failed read-token returned %d bytes", len(got))
			}
			if a, err := signertest.Approvals(state); err != nil || !slices.Equal(a, row.approvals) {
				t.Errorf("the helper prompted for %q, %v, want %q", a, err, row.approvals)
			}
		})
	}
}

func TestASignerThatIsNotAnExecHelperReadsNoToken(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReadToken(s); !errors.Is(err, ErrReadTokenUnsupported) {
		t.Errorf("got %v, want %v", err, ErrReadTokenUnsupported)
	}
}

const joinRefused = "refusing to sign this join"

func deviceJoin(t *testing.T, tenant string) []byte {
	t.Helper()
	b, err := canon.Encode(agentdoc.DeviceJoin{
		InviteID: strings.Repeat("3f", 16), Key: keyLine(t, 1), Kind: "software", ReadKey: keyLine(t, 2), Tenant: tenant,
		TS: 1_700_000_100,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestADeviceJoinIsRefusedOverABaselineOrAnotherTenantsAnchor(t *testing.T) {
	for _, row := range []struct {
		name      string
		setup     func(t *testing.T, s ssh.Signer, state string)
		tenant    string
		refused   bool
		approvals []string
	}{
		{"a join of the anchor's tenant is signed after its own approval", holdsAnchor, anchorTenant, false, []string{"read-token", "sign"}},
		{"a join of another tenant than the anchor's is refused before any prompt", holdsAnchor, tenantA, true, []string{"read-token"}},
		{"a join over a baseline is refused before any prompt", tookAnchor, anchorTenant, true, []string{"read-token"}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, state := tokenHelper(t, "")
			row.setup(t, s, state)
			_, err := sshsig.Sign(s, agentdoc.NamespaceDeviceJoin, deviceJoin(t, row.tenant))
			if refused := helperAnswer(err, joinRefused) == joinRefused; refused != row.refused || (!refused && err != nil) {
				t.Fatalf("got %v, and want a refusal that starts with %q: %t", err, joinRefused, row.refused)
			}
			if a, err := signertest.Approvals(state); err != nil || !slices.Equal(a, row.approvals) {
				t.Errorf("the helper prompted for %q, %v, want %q", a, err, row.approvals)
			}
		})
	}
}
