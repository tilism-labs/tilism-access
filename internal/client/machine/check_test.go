package machine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/ownerwarn"
)

func machineDirs(t *testing.T, ownerState bool) localstate.Paths {
	t.Helper()
	root := t.TempDir()
	p := localstate.Paths{Mode: filepath.Join(root, "mode"), Owner: filepath.Join(root, "owner"), Agent: filepath.Join(root, "agent")}
	for _, dir := range []string{p.Owner, p.Agent} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if ownerState {
		if err := os.WriteFile(filepath.Join(p.Owner, localstate.StateFile), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestMismatchesNamesEachHalfFinishedSetup(t *testing.T) {
	const (
		ownerUnfinished = "Owner setup didn't finish. Run tlmaccess init owner, or tlmaccess mode remove owner."
		notJoined       = "Agent not joined. Ask your owner for a join token (they run tlmaccess agent add NAME on their device), then run tlmaccess init --token."
		agentUnfinished = "Agent setup didn't finish. Run tlmaccess init --token with a new token from your owner (tlmaccess agent add NAME), or tlmaccess mode remove agent."
		waiting         = "Server waiting for enrolment. Your owner runs tlmaccess host add NAME on their device, or paste a server token with tlmaccess init server."
		serverUnfinish  = "Server setup didn't finish. Run tlmaccess init server, or tlmaccess mode remove server."
		ownerStray      = "This machine has owner state but isn't set up as an owner device. Run tlmaccess mode add owner."
		serverStray     = "The host service here is enrolled but this machine isn't set up as a server. Run tlmaccess mode add server."
	)
	tests := []struct {
		name          string
		ownerState    bool
		stored        Stored
		storedErr     error
		agent, server Presence
		want          []string
	}{
		{"nothing stored and nothing found", false, Stored{}, nil, Absent, Absent, nil},
		{"a finished owner", true, Stored{Owner: Done}, nil, Absent, Absent, nil},
		{"owner stored and no owner state", false, Stored{Owner: Done}, nil, Unknown, Unknown, []string{ownerUnfinished}},
		{"agent not joined", false, Stored{Agent: NotJoined}, nil, Absent, Unknown, []string{notJoined}},
		{"agent joined and no key", false, Stored{Agent: Done}, nil, Absent, Unknown, []string{agentUnfinished}},
		{"server waiting for enrolment", false, Stored{Server: WaitingForEnrolment}, nil, Unknown, Absent, []string{waiting}},
		{"server enrolment started", false, Stored{Server: Started}, nil, Unknown, Absent, []string{serverUnfinish}},
		{"owner state and no owner mode", true, Stored{}, nil, Unknown, Unknown, []string{ownerStray}},
		{"an agent directory and no agent mode", false, Stored{}, nil, Present, Unknown,
			[]string{"This machine has an agent key in AGENTDIR but isn't set up as an agent. Run tlmaccess mode add agent, or ask your owner to revoke it (tlmaccess agent revoke NAME) and then delete that directory."}},
		{"an enrolled host service and no server mode", false, Stored{}, nil, Unknown, Present, []string{serverStray}},
		{"unknown probes say nothing, whatever is stored", false, Stored{Agent: NotJoined, Server: Started}, nil, Unknown, Unknown, nil},
		{"owner and agent under one user", true, Stored{Owner: Done, Agent: Done}, nil, Present, Unknown, []string{ownerwarn.DangerLine}},
		{"an unknown agent probe withholds the danger line", true, Stored{Owner: Done}, nil, Unknown, Unknown, nil},
		{"a mode file that can't be read is the only mode line", true, nil, ErrUnreadable, Present, Present,
			[]string{"Tilism Access can't read the mode file MODEFILE. Fix its permissions, or delete it and run tlmaccess init.", ownerwarn.DangerLine}},
		{"a mode file from a newer Tilism Access", true, nil, ErrNewer, Unknown, Unknown,
			[]string{"The mode file MODEFILE was written by a newer Tilism Access. Upgrade this Tilism Access."}},
		{"a mode file that is damaged", false, nil, ErrInvalid, Unknown, Unknown,
			[]string{"The mode file MODEFILE is damaged. Delete it and run tlmaccess init."}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := machineDirs(t, tc.ownerState)
			got := Mismatches(Inputs{Paths: p, Stored: tc.stored, StoredErr: tc.storedErr, Agent: tc.agent, Server: tc.server})
			var want []string
			for _, w := range tc.want {
				want = append(want, strings.NewReplacer("AGENTDIR", p.Agent, "MODEFILE", p.Mode).Replace(w))
			}
			if !slices.Equal(got, want) {
				t.Errorf("Mismatches = %q, want %q", got, want)
			}
		})
	}
}

func TestMismatchesNamesAnOwnerWaitingForItsAccountTokenOrItsBackupKey(t *testing.T) {
	const waiting = "Owner setup is waiting for the account token from your operator. Send them the tenant create flags that tlmaccess init owner printed," +
		" then run tlmaccess init owner --token-file FILE."
	const noBackup = "Owner setup is waiting for your 2 recovery keys. Run tlmaccess init owner in a terminal to make them, before your first publish."
	tests := []struct {
		name            string
		state           State
		account, backup Presence
		want            []string
	}{
		{"keys made and no account", Started, Absent, Unknown, []string{waiting}},
		{"an account recorded", Started, Present, Unknown, nil},
		{"an owner state that tells nothing", Started, Unknown, Unknown, nil},
		{"an account recorded and no backup key", Started, Present, Absent, []string{noBackup}},
		{"a setup that is done says nothing of the backup", Done, Present, Absent, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Mismatches(Inputs{Paths: machineDirs(t, true), Stored: Stored{Owner: tc.state}, OwnerAccount: tc.account, OwnerBackup: tc.backup})
			if !slices.Equal(got, tc.want) {
				t.Errorf("Mismatches = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAnOwnerStateItCannotSearchIsUnknownAndNeverAbsent(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p := localstate.Paths{Mode: "mode", Owner: filepath.Join(file, "owner"), Agent: filepath.Join(file, "agent")}
	if got := Mismatches(Inputs{Paths: p, Stored: Stored{Owner: Done}}); got != nil {
		t.Errorf("Mismatches for an owner state that can't be searched = %q, want none", got)
	}
}
