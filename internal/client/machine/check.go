package machine

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tlmaccess/internal/client/localstate"
	"github.com/tilism-labs/tlmaccess/internal/client/sshconfig"
	"github.com/tilism-labs/tlmaccess/internal/ownerwarn"
)

type Presence uint8

// Unknown is the zero value, so a probe that a later part hasn't built reports it. A mismatch needs a probe that says
// Present or Absent.
const (
	Unknown Presence = iota
	Absent
	Present
)

type Inputs struct {
	Paths     localstate.Paths
	Stored    Stored
	StoredErr error
	Agent     Presence
	Server    Presence
	// OwnerAccount is whether the owner state names an account: Absent when the keys are made and no account token has
	// come, Present once it has, and Unknown otherwise.
	OwnerAccount Presence
	// OwnerBackup is whether the owner state holds its 2 recovery keys: Absent when the device key and the account are there
	// and the recovery keys are not, and Present once they are made.
	OwnerBackup Presence
}

// BackupWaiting is what a device says of an owner setup that has its account and not its 2 recovery keys, in status and in
// the refusal of a first publish, so that the 2 never differ.
//
//nolint:gosec // G101: a sentence for the person, which names no credential
const BackupWaiting = "Owner setup is waiting for your 2 recovery keys. Run tlmaccess init owner in a terminal to make them, before your first publish."

// AgentNotJoined is what a machine says of an agent setup that has no join token yet, in status and in `init agent` that
// was given none, so that the 2 never differ.
const AgentNotJoined = "Agent not joined. Ask your owner for a join token (they run tlmaccess agent add NAME on their device), then run tlmaccess init --token."

// Mismatches returns the half-finished-setup lines, each with its fix, in the order of the modes and then the same-user
// danger. A non-empty result means status exits 3, and an unknown probe adds no line. A mode file that can't be used
// counts as no stored mode, so it is the only mode line.
func Mismatches(in Inputs) []string {
	owner := ownerProbe(in.Paths.Owner)
	var lines []string
	if in.StoredErr != nil {
		lines = append(lines, unusable(in.Paths.Mode, in.StoredErr))
	} else {
		probes := map[Mode]Presence{Owner: owner, Agent: in.Agent, Server: in.Server}
		texts := wordsOf(in.Paths)
		for _, mode := range Modes() {
			state, stored := in.Stored[mode]
			switch {
			case stored && probes[mode] == Absent:
				lines = append(lines, texts[mode].unfinished(state))
			case mode == Owner && state == Started && owner == Present && in.OwnerAccount == Absent:
				lines = append(lines, texts[mode].waiting)
			case mode == Owner && state == Started && owner == Present && in.OwnerBackup == Absent:
				lines = append(lines, texts[mode].noBackup)
			case !stored && probes[mode] == Present:
				lines = append(lines, texts[mode].stray)
			}
		}
	}
	if owner == Present && in.Agent == Present && ownerwarn.SameUser(in.Paths.Owner, in.Paths.Agent) {
		lines = append(lines, ownerwarn.DangerLine)
	}
	return lines
}

// ownerProbe looks for the owner state. A directory it can't search is Unknown.
func ownerProbe(dir string) Presence {
	switch found, err := localstate.OwnerStatePresent(dir); {
	case err != nil:
		return Unknown
	case found:
		return Present
	}
	return Absent
}

type words struct {
	unfinished func(State) string
	waiting    string
	noBackup   string
	stray      string
	left       string
}

func wordsOf(p localstate.Paths) map[Mode]words {
	include := sshconfig.IncludeLines(sshconfig.ConfigPath(p.Owner))
	return map[Mode]words{
		Owner: {
			unfinished: func(State) string {
				return "Owner setup didn't finish. Run tlmaccess init owner, or tlmaccess mode remove owner."
			},
			waiting: "Owner setup is waiting for the account token from your operator. Send them the tenant create flags that tlmaccess init owner printed," +
				" then run tlmaccess init owner --token-file FILE.",
			noBackup: BackupWaiting,
			stray:    "This machine has owner state but isn't set up as an owner device. Run tlmaccess mode add owner.",
			left: "Your owner state is still in " + p.Owner + ": revoke this device's keys from another owner device," +
				" then delete that directory. If Tilism Access added its 2 lines to the top of ~/.ssh/config, they are still there," +
				" and you delete them yourself:\n  " + include[0] + "\n  " + include[1],
		},
		Agent: {
			unfinished: func(s State) string {
				if s == NotJoined {
					return AgentNotJoined
				}
				return "Agent setup didn't finish. Run tlmaccess init --token with a new token from your owner (tlmaccess agent add NAME), or tlmaccess mode remove agent."
			},
			stray: "This machine has an agent key in " + p.Agent + " but isn't set up as an agent. Run tlmaccess mode add agent," +
				" or ask your owner to revoke it (tlmaccess agent revoke NAME) and then delete that directory.",
			left: "Its key and certificates are still in " + p.Agent + ": ask your owner to revoke this agent (tlmaccess agent revoke NAME)," +
				" then delete that directory.",
		},
		Server: {
			unfinished: func(s State) string {
				if s == WaitingForEnrolment {
					return "Server waiting for enrolment. Your owner runs tlmaccess host add NAME on their device, or paste a server token with tlmaccess init server."
				}
				return "Server setup didn't finish. Run tlmaccess init server, or tlmaccess mode remove server."
			},
			stray: "The host service here is enrolled but this machine isn't set up as a server. Run tlmaccess mode add server.",
			left:  "Its trust anchor and host config are still in place: ask your owner to remove this server (tlmaccess host remove NAME).",
		},
	}
}

func unusable(path string, err error) string {
	switch {
	case errors.Is(err, ErrNewer):
		return fmt.Sprintf("The mode file %s was written by a newer Tilism Access. Upgrade this Tilism Access.", path)
	case errors.Is(err, ErrUnreadable):
		return fmt.Sprintf("Tilism Access can't read the mode file %s. Fix its permissions, or delete it and run tlmaccess init.", path)
	}
	return fmt.Sprintf("The mode file %s is damaged. Delete it and run tlmaccess init.", path)
}
