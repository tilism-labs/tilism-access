package journey

import (
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/client/keys"
)

func waiting(flags string) []byte {
	return []byte("Your owner key owner works, and is saved on this device.\n" +
		"Your keys are ready. To make your account, give your operator these flags for tlmaccess-coordinator tenant create:\n" +
		flags + "\nThe operator sends back an account token. Then run: tilism init owner --token-file FILE\n")
}

func TestParseAnchorReadsTheFlagsThatTheOwnersToolPrints(t *testing.T) {
	const awkward = "ssh-ed25519 AAAA it's"
	for _, c := range []struct {
		name    string
		out     []byte
		want    Anchor
		wantErr string
	}{
		{"keys, read key and threshold, as AnchorFlags writes them",
			waiting("--anchor-key 'ssh-ed25519 AAAA owner' --anchor-key 'ssh-ed25519 BBBB recovery-1' --anchor-key 'ssh-ed25519 DDDD recovery-2' " +
				"--anchor-recovery-key 'ssh-ed25519 BBBB recovery-1' --anchor-recovery-key 'ssh-ed25519 DDDD recovery-2' --anchor-read-key 'ssh-ed25519 CCCC' --anchor-threshold 1"),
			Anchor{Keys: []string{"ssh-ed25519 AAAA owner", "ssh-ed25519 BBBB recovery-1", "ssh-ed25519 DDDD recovery-2"},
				ReadKeys: []string{"ssh-ed25519 CCCC"}, RecoveryKeys: []string{"ssh-ed25519 BBBB recovery-1", "ssh-ed25519 DDDD recovery-2"}, Threshold: 1}, ""},
		{"a key with a quote in it, as canon.ShellWord writes it", waiting("--anchor-key " + canon.ShellWord(awkward) + " --anchor-recovery-key " + canon.ShellWord(awkward)),
			Anchor{Keys: []string{awkward}, RecoveryKeys: []string{awkward}}, ""},
		{"output with no anchor line", []byte("Your keys are ready.\n"), Anchor{}, "no line that introduces the anchor flags"},
		{"a line with no --anchor-key", waiting("--anchor-threshold 1"), Anchor{}, "no --anchor-key"},
		{"a line with no --anchor-recovery-key", waiting("--anchor-key 'ssh-ed25519 AAAA' --anchor-threshold 1"), Anchor{}, "no --anchor-recovery-key"},
		{"a flag that is not an anchor flag", waiting("--anchor-key 'ssh-ed25519 AAAA' --name evil"), Anchor{}, "not an anchor flag"},
		{"a flag with no value", waiting("--anchor-key 'ssh-ed25519 AAAA' --anchor-read-key"), Anchor{}, "has no value"},
		{"a threshold that is not a count", waiting("--anchor-key 'ssh-ed25519 AAAA' --anchor-threshold 0"), Anchor{}, "not a count"},
		{"a quote that is never closed", waiting("--anchor-key 'ssh-ed25519 AAAA"), Anchor{}, "never closed"},
		{"an expansion", waiting("--anchor-key $HOME"), Anchor{}, "outside quotes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseAnchor(c.out)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Errorf("ParseAnchor returned %+v, %v, want an error that holds %q", got, err, c.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got.Keys, c.want.Keys) || !slices.Equal(got.ReadKeys, c.want.ReadKeys) ||
				!slices.Equal(got.RecoveryKeys, c.want.RecoveryKeys) || got.Threshold != c.want.Threshold {
				t.Errorf("ParseAnchor = %+v, %v, want %+v", got, err, c.want)
			}
		})
	}
}

func TestCreateTenantForPassesTheWholeAnchor(t *testing.T) {
	f := &fakeCoordinator{out: "created tenant " + testTenant + "\n"}
	a := Anchor{Keys: []string{"ssh-ed25519 AAAA one"}, ReadKeys: []string{"ssh-ed25519 BBBB read"},
		RecoveryKeys: []string{"ssh-ed25519 CCCC rec-1", "ssh-ed25519 DDDD rec-2"}, Threshold: 1}
	acct, err := CreateTenantFor(t.Context(), f, "acme", a)
	if want := (keys.Account{Tenant: testTenant, URL: testURL, Pin: testPin}); err != nil || acct != want {
		t.Fatalf("CreateTenantFor = %+v, %v, want %+v", acct, err, want)
	}
	want := []string{"tenant", "create", "--kek", "/work/kek", "--name", "acme",
		"--anchor-key", "ssh-ed25519 AAAA one", "--anchor-read-key", "ssh-ed25519 BBBB read",
		"--anchor-recovery-key", "ssh-ed25519 CCCC rec-1", "--anchor-recovery-key", "ssh-ed25519 DDDD rec-2", "--anchor-threshold", "1"}
	if !slices.Equal(f.args, want) {
		t.Errorf("Command got %q, want %q", f.args, want)
	}
}
