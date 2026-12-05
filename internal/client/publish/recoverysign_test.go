package publish

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/client/keys"
	"github.com/tilism-labs/tilism-access/internal/client/localstate"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/policydoc"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

func TestTheRecoverySignerAsksBeforeARecoveryKeySignsAPolicy(t *testing.T) {
	t.Parallel()
	const moved = "https://console.moved.example"
	tests := []struct {
		name    string
		spare   bool
		answer  string
		json    bool
		confirm func(t *testing.T, policy []byte) string
		want    error
		says    []string
		saysNot []string
	}{
		{name: "a policy that keeps no new key, after a yes", answer: "y",
			says: []string{"A recovery today already keeps every key of this policy.", `Sign with your recovery key "backup-1"?`}},
		{name: "a key added after the base, and a no", spare: true, answer: "n",
			want: errRecoverySignDeclined, says: []string{"which a recovery today would not keep:", `admin key "spare"`}, saysNot: []string{`"mac"`}},
		{name: "the app's form with the hash of another move", json: true,
			confirm: func(t *testing.T, policy []byte) string {
				return mustConfirmHash(t, reExpire(t, policy, "https://console.other.example", 0))
			},
			want: ErrConfirmMove, saysNot: []string{"Sign with"}},
		// The rerun that the owner's yes makes builds the same move at a later second, so the hash leaves the expiry out.
		{name: "the app's form with the hash that the stop printed, an expiry ago", json: true,
			confirm: func(t *testing.T, policy []byte) string { return mustConfirmHash(t, reExpire(t, policy, moved, -60)) }, saysNot: []string{"Sign with"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := publishedWorld(t, passphraseBackup)
			w.serveKeyLists(t, true, false)
			var spareLine string
			if tc.spare {
				spareLine = keyLineOf(t)
				w.phonePublishes(t, func(d *policydoc.Doc) {
					d.AdminKeys = policydoc.NewList(append(adminKeys(*d), policydoc.AdminKey{Key: spareLine, Label: "spare", Kind: "software"})...)
				})
			}
			w.answer(tc.answer)
			published := w.askpassAsked(t)
			var doc []byte
			var got RecoverySignature
			err := w.admin.LockedState(func(paths localstate.Paths, s *keys.State) error {
				p := w.publisher()
				r, err := p.openRevocation(t.Context(), paths, s, "")
				if err != nil {
					t.Fatalf("the run's follow: %v", err)
				}
				w.out.Reset()
				doc = movedPolicy(t, r.head, moved)
				run := RecoverySigning{Policy: doc, JSON: tc.json}
				if tc.confirm != nil {
					run.ConfirmMove = tc.confirm(t, doc)
				}
				got, err = p.SignByRecoveryKey(t.Context(), paths, *s, &r.head, run)
				return err
			})
			asked := w.askpassAsked(t) - published
			if !errors.Is(err, tc.want) {
				t.Fatalf("SignByRecoveryKey = %v, want %v", err, tc.want)
			}
			shown := w.out.String()
			for _, s := range tc.says {
				if !strings.Contains(shown, s) {
					t.Errorf("the owner was shown %q, which does not say %q", shown, s)
				}
			}
			for _, s := range tc.saysNot {
				if strings.Contains(shown, s) {
					t.Errorf("the owner was shown %q, which says %q", shown, s)
				}
			}
			if tc.spare {
				fp := ssh.FingerprintSHA256(mustKeyLine(t, spareLine))
				if !strings.Contains(shown, fp) {
					t.Errorf("the list does not name spare by its fingerprint %s: %q", fp, shown)
				}
			}
			if tc.want != nil {
				var stop ConfirmMoveStop
				if errors.As(err, &stop) && (stop.Hash != mustConfirmHash(t, doc) || ConsoleMoveStopID(err) != stopConfirmMove) {
					t.Errorf("the stop is %s with hash %s, want %s with the policy's fresh hash", ConsoleMoveStopID(err), stop.Hash, stopConfirmMove)
				}
				if asked != 0 || got.Sig != nil {
					t.Errorf("a refused signing asked %d passphrases and returned a signature: %v", asked, got.Sig != nil)
				}
				return
			}
			if _, err := sshsig.Verify([]ssh.PublicKey{w.backupPub}, policydoc.Namespace, doc, got.Sig); err != nil || got.Label != "backup-1" || asked != 1 {
				t.Errorf("the signature by %s after %d passphrases does not verify under backup-1: %v", got.Label, asked, err)
			}
		})
	}
}

func movedPolicy(t *testing.T, head policydoc.Parsed, url string) []byte {
	t.Helper()
	doc := head.Doc()
	doc.Previous, doc.Version = policydoc.Hash(head.Bytes()), doc.Version+1
	doc.Services.ConsoleURL = url
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func reExpire(t *testing.T, policy []byte, url string, seconds int64) []byte {
	t.Helper()
	draft, err := policydoc.ParseDraft(policy)
	if err != nil {
		t.Fatal(err)
	}
	doc := draft.DraftDoc()
	doc.Services.ConsoleURL, doc.Expires = url, doc.Expires+seconds
	raw, err := policydoc.Encode(&doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func mustConfirmHash(t *testing.T, policy []byte) string {
	t.Helper()
	hash, err := confirmMoveHash(policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func mustKeyLine(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	pub, err := names.KeyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
