package signer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/signer/signertest"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func followCalls(t *testing.T, logPath string) int {
	t.Helper()
	return len(slices.DeleteFunc(calls(t, logPath), func(c string) bool { return c != "follow" }))
}

// Each row is a request over a cap of 1 request, which the client refuses with [ErrShape] before any helper runs.
func TestFollowSendsNoRequestOverItsCaps(t *testing.T) {
	entry := Entry{Doc: []byte("a policy"), Sigs: [][]byte{[]byte("a signature")}}
	for _, row := range []struct {
		name string
		req  FollowRequest
	}{
		{"65 policy entries", FollowRequest{Policies: slices.Repeat([]Entry{entry}, MaxFollowPolicies+1)}},
		{"an entry with no signature", FollowRequest{Policies: []Entry{{Doc: entry.Doc}}}},
		{"a signature of 16,385 bytes", FollowRequest{Policies: []Entry{{Doc: entry.Doc, Sigs: [][]byte{make([]byte, maxFollowSig+1)}}}}},
		{"entries of more than 16,777,216 bytes", FollowRequest{Policies: []Entry{{Doc: make([]byte, MaxFollowBytes), Sigs: entry.Sigs}}}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, logPath := loadHelper(t, "")
			if _, err := Follow(s, row.req); !errors.Is(err, ErrShape) {
				t.Fatalf("got %v, want %v", err, ErrShape)
			}
			if n := followCalls(t, logPath); n != 0 {
				t.Errorf("the helper was called %d times with follow, want 0", n)
			}
		})
	}
}

func chainSigner(t testing.TB, n int) ssh.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("tlmaccess signer batch test key " + strconv.Itoa(n)))
	s, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(seed[:]))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// extend is chain with n more policies of tenantA after its last, each signed by key signer. stamp sets each one's
// expiry apart, so that 2 chains extended from 1 base by other stamps fork there.
func extend(t testing.TB, chain []Entry, n int, stamp int64, signer int) []Entry {
	t.Helper()
	chain = slices.Clone(chain)
	for range n {
		d := policyDoc(t, tenantA, uint64(len(chain)+1))
		d.Expires, d.Previous = stamp+int64(len(chain)), ""
		if len(chain) > 0 {
			d.Previous = policydoc.Hash(chain[len(chain)-1].Doc)
		}
		raw, err := policydoc.Encode(&d)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := sshsig.Sign(chainSigner(t, signer), policydoc.Namespace, raw)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, Entry{Doc: raw, Sigs: [][]byte{sig}})
	}
	return chain
}

func testChain(t testing.TB, n int) []Entry { return extend(t, nil, n, 2_000_000_000, 1) }

func pairOf(t testing.TB, e Entry) Publish {
	t.Helper()
	d, err := policydoc.ParseDraft(e.Doc)
	if err != nil {
		t.Fatal(err)
	}
	kl, err := policydoc.EncodeKeyList(policydoc.NewKeyList(d.DraftDoc(), policydoc.Hash(e.Doc)))
	if err != nil {
		t.Fatal(err)
	}
	return Publish{Policy: document(policydoc.Namespace, e.Doc), KeyList: document(policydoc.KeyListNamespace, kl)}
}

func followHelper(t *testing.T, fault string, version uint64, hash string) (s ssh.Signer, state, logPath string) {
	t.Helper()
	state = t.TempDir()
	t.Setenv(signertest.StateEnv, state)
	t.Setenv(signertest.TokenEnv, strings.Join([]string{
		"tlmaccess-device-v1", "desktop", tenantA, "https://coordinator.example.test", "sha256:" + strings.Repeat("a", 64),
		strings.Repeat("3f", 16), strings.Repeat("b4", 32), strings.Repeat("01", 32), strconv.FormatUint(version, 10), hash,
	}, " "))
	s, logPath = loadHelper(t, fault)
	return s, state, logPath
}

func signedUpTo(t *testing.T, s ssh.Signer, chain []Entry, n int) {
	t.Helper()
	first := pairOf(t, chain[0])
	if _, err := SignFirstPublish(s, first.Policy, first.KeyList); err != nil {
		t.Fatal(err)
	}
	for _, e := range chain[1:n] {
		if _, err := SignPublish(s, pairOf(t, e)); err != nil {
			t.Fatal(err)
		}
	}
}

func heldAnchor(t *testing.T, s ssh.Signer) {
	t.Helper()
	if _, err := ReadToken(s); err != nil {
		t.Fatal(err)
	}
}

func heldRecovery(t *testing.T, e Entry) {
	t.Helper()
	if err := signertest.HoldRecoveryBaseline(os.Getenv(signertest.StateEnv), e.Doc); err != nil {
		t.Fatal(err)
	}
}

func TestParseHeldReadsRecoveryAsItReadsAPolicy(t *testing.T) {
	hash := "sha256:" + strings.Repeat("a", 64)
	for _, row := range []struct {
		name string
		line string
		want Held
		err  error
	}{
		{name: "recovery with a leading zero", line: "recovery 03 " + hash, err: ErrHelperOutput},
	} {
		t.Run(row.name, func(t *testing.T) {
			held, err := parseHeld(row.line)
			if !errors.Is(err, row.err) || held != row.want {
				t.Errorf("parseHeld = %+v, %v, want %+v, %v", held, err, row.want, row.err)
			}
		})
	}
}

func TestFollowAnswersAsTheConformanceRowsSay(t *testing.T) {
	signertest.NeedVerifier(t)
	chain := testChain(t, 4)
	other := extend(t, chain[:1], 1, 1_900_000_000, 1)[1]
	otherThird := extend(t, chain[:2], 1, 1_900_000_000, 1)[2]
	for _, row := range []struct {
		name     string
		fault    string
		setup    func(t *testing.T, s ssh.Signer)
		req      FollowRequest
		want     error
		text     string
		held     Held
		baseline uint64
	}{
		{name: "a helper with no baseline and no anchor answers policy none to no entries"},
		{name: "a helper with no baseline and no anchor refuses an entry", req: FollowRequest{Policies: chain[:1]}, want: ErrFollowRefused},
		{name: "an answer that is none of the 4 forms is the helper's fault", fault: signertest.FaultFollowGarbage, want: ErrHelperOutput},
		{
			name: "entries with a version missing after the baseline are refused, and the refusal names it", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 1) },
			req: FollowRequest{Policies: chain[2:]}, want: ErrFollowRefused, text: "policy version 2 is missing", baseline: 1,
		},
		{
			name: "a helper that holds an anchor answers it to no entries", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) },
			held: Held{Anchor: true, Version: 2, Hash: policydoc.Hash(chain[1].Doc)},
		},
		{
			name: "a first entry that does not hash to the anchor is refused, the refusal names its version, and no baseline is held", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) },
			req: FollowRequest{Policies: []Entry{other}}, want: ErrFollowRefused, text: "anchor at version 2",
		},
		{
			name: "the anchor's document is taken as the first baseline", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) },
			req: FollowRequest{Policies: chain[1:]}, held: Held{Version: 4, Hash: policydoc.Hash(chain[3].Doc)}, baseline: 4,
		},
		{
			name: "a helper that holds an unmatched recovery baseline answers recovery to no entries", setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, chain[2]) },
			held: Held{Recovery: true, Version: 3, Hash: policydoc.Hash(chain[2].Doc)}, baseline: 3,
		},
		{
			name: "an entry at an unmatched recovery baseline's version with another hash is refused as an unconfirmed recovery", setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, chain[2]) },
			req: FollowRequest{Policies: []Entry{otherThird}}, want: ErrRecoveryNotOnChain, text: "unconfirmed recovery at 3", baseline: 3,
		},
		{
			name: "the version after an unmatched recovery baseline, which its admin keys verify, is refused as an unconfirmed recovery", setup: func(t *testing.T, _ ssh.Signer) { heldRecovery(t, chain[2]) },
			req: FollowRequest{Policies: chain[3:]}, want: ErrRecoveryNotOnChain, text: "unconfirmed recovery at 3", baseline: 3,
		},
		{
			name: "a sign-publish over an unmatched recovery baseline is refused, and the baseline stays unmatched", setup: func(t *testing.T, s ssh.Signer) {
				heldRecovery(t, chain[1])
				if _, err := SignPublish(s, pairOf(t, chain[2])); !errors.Is(err, ErrDeclined) {
					t.Fatalf("got %v, want the helper to decline a publish over an unmatched recovery baseline in production's words", err)
				}
			},
			held: Held{Recovery: true, Version: 2, Hash: policydoc.Hash(chain[1].Doc)}, baseline: 2,
		},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, state, _ := followHelper(t, row.fault, 2, policydoc.Hash(chain[1].Doc))
			if row.setup != nil {
				row.setup(t, s)
			}
			held, err := Follow(s, row.req)
			if !errors.Is(err, row.want) || (err != nil && !strings.Contains(err.Error(), row.text)) {
				t.Fatalf("got %v, want %v that says %q", err, row.want, row.text)
			}
			if held != row.held {
				t.Errorf("the helper answers that it holds %+v, want %+v", held, row.held)
			}
			if v, _, err := signertest.Baseline(state); err != nil || v != row.baseline {
				t.Errorf("the helper holds the baseline version %d (%v), want %d", v, err, row.baseline)
			}
		})
	}
}

func TestKeepsBaselineIsTheHelpersOwnAnswerToFollow(t *testing.T) {
	signertest.NeedVerifier(t)
	chain := testChain(t, 4)
	for _, row := range []struct {
		name    string
		fault   string
		notExec bool
		setup   func(t *testing.T, s ssh.Signer)
		want    bool
	}{
		{name: "a helper with no baseline and no anchor", want: false},
		{name: "a signer that is not an exec helper", notExec: true, want: false},
		{name: "a helper with no state directory answers follow with unknown command", setup: func(t *testing.T, _ ssh.Signer) { t.Setenv(signertest.StateEnv, "") }, want: false},
		{name: "a helper whose answer cannot be read", fault: signertest.FaultFollowGarbage, want: true},
		{name: "a helper that holds an anchor", setup: func(t *testing.T, s ssh.Signer) { heldAnchor(t, s) }, want: true},
		{name: "a helper that holds a baseline", setup: func(t *testing.T, s ssh.Signer) { signedUpTo(t, s, chain, 1) }, want: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _, _ := followHelper(t, row.fault, 2, policydoc.Hash(chain[1].Doc))
			if row.notExec {
				s = chainSigner(t, 1)
			}
			if row.setup != nil {
				row.setup(t, s)
			}
			if got := KeepsBaseline(s); got != row.want {
				t.Errorf("KeepsBaseline = %v, want %v", got, row.want)
			}
		})
	}
}
