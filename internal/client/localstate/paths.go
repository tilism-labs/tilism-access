// Package localstate is where the tlmaccess CLI keeps its own files on one machine: the paths, the atomic write and the
// locks. A second implementation, such as the Mac app, reads the same layout.
package localstate

import (
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
)

// ErrNoConfigDir is returned when neither XDG_CONFIG_HOME nor HOME names a directory, so the CLI has nowhere to put
// its files.
var ErrNoConfigDir = errors.New("this machine has no config directory. Set HOME or XDG_CONFIG_HOME")

// StateFile is the file whose presence means the owner state exists. The mode file and the locks never count.
const StateFile = "state.json"

// PendingPublishFile is the file in the owner directory that holds a signed change until the coordination service accepts it,
// so a failed upload sends this change again and never asks for it again. A command that changes the admin keys or their
// rules refuses while it exists, because the change was signed for those keys.
const PendingPublishFile = "pending-publish.json"

// RecoveryDir is the directory beside state.json that holds the documents of the recovery record, 1 file for each, named by
// the hash of its object. The keys package owns it and deletes every file there that the saved index does not name.
const RecoveryDir = "recovery"

// FollowerFile is the record of the policy chain that the owner's device follows, in the owner state directory.
const FollowerFile = "head.json"

// OwedRetiresFile is the record in the owner state directory of the dropped read and delegate keys whose records this device
// still owes a retire. It is not a field of state.json because keys.Load refuses a field that it does not know, so an older
// tlmaccess would refuse the whole state.
const OwedRetiresFile = "owed-retires.json"

// KeptFile is the kept set in the owner state directory: the records that this device has seen listed or posted, which `tlmaccess
// status` judges each host by. It is a file of its own for the reason that [OwedRetiresFile] is.
const KeptFile = "kept-records.json"

// ApprovalJournalFile is the owner's journal of the certificates that `approve` signed. It keeps a request from getting a 2nd
// certificate, and holds a signed certificate until the coordination service has it.
const ApprovalJournalFile = "approvals.journal"

// NotificationsFile is the record of the newest `ts` that this device sent to RegisterNotifications or UnregisterNotifications,
// by which the coordination service orders a device's calls. It is kept apart from state.json, whose strict decode would make an
// older binary refuse a new field.
const NotificationsFile = "notifications.json"

// OwnerChangesFile is the record of the owner changes that this device last saw waiting and of the ends that it decided for
// them, which `pending --json` lists as `answered`.
const OwnerChangesFile = "owner-changes.json"

// InvitePinsDir is the directory of the approver's invite pins and their counts, in the owner state directory. It is not in
// a key directory, because a pin is no key material.
const InvitePinsDir = "invite-pins"

// JoinRequestPinsDir is the directory of the approver's pins of the join requests that it answered, apart from
// [InvitePinsDir] because a request_id is chosen by the new device and has the form of an invite_id, so 1 directory would
// let a joiner name its request after an invite whose pin this device keeps.
const JoinRequestPinsDir = "join-request-pins"

// DeviceInvitesDir is the directory of the records of a device invite and of its approvals, beside [InvitePinsDir], which
// keeps the pin and the count of the same invites. It is not in a key directory, because a record holds no key material.
const DeviceInvitesDir = "device-invites"

// HostJoinsDir is the directory of the records of server joins: 1 record for each server name that a join answered or
// claimed for, and 1 mark for each code secret that this device answered, kept for 930 seconds across restarts.
const HostJoinsDir = "host-joins"

// DeviceJoinFile is the record of the join of this device to the owner's account by a device token. It is 1 file apart from
// state.json, because keys.Load refuses a field that it does not know and a device joins once.
const DeviceJoinFile = "device-join.json"

// SigninAddRunFile is the record of the newest add that `tlmaccess signin add PROVIDER --begin --json` started, which only
// `signin add --finish --json` reads, and removes before it redeems the code. Each begin replaces it, so that only the
// newest run can finish.
const SigninAddRunFile = "signin-add-run.json"

// SigninJoinVerifierFile is the private file that holds a sign-in join's PKCE verifier and the confirmed service between
// `tlmaccess init --join-signin --begin` and its `--finish`. The finish removes it before it redeems the code, so a verifier is
// used once and only the newest begin's code can redeem.
const SigninJoinVerifierFile = "signin-join-verifier.json"

// SigninJoinHandleFile is the private file that holds the sign-in handle of a redeemed join code between the finish's redeem
// and its owner's yes. A new redeem replaces it, and the yes removes it before it sends, so the handle is spent once and is in
// no output.
const SigninJoinHandleFile = "signin-join-handle"

// SigninJoinFile is the record of this device's join request of a sign-in join, which every later run of the join reads.
const SigninJoinFile = "signin-join.json"

// SignUpRunFile is the record of the newest sign-up that `tlmaccess init owner --begin --json` started, which only `init
// owner --finish --json` reads, and removes before it sends the code. Each begin replaces it, so that only the newest
// begin can finish.
const SignUpRunFile = "signup-run.json"

// AuditDir is the directory that holds the device's activity-log check: its state and the policy versions that the check
// reads back. It is not a field of state.json, because keys.Load refuses a field that it does not know, so an older tlmaccess
// would refuse the whole state.
const AuditDir = "audit"

// AuditStateFile is the file in [AuditDir] that holds the device's audit state. It is here because the policy archive, which
// the check imports, bounds itself while this file is absent.
const AuditStateFile = "state.json"

// LoginCertFile is the owner's login certificate, below the owner state directory. It is here, and not in the package that
// signs it, because the ssh config writer names it and that package may not import the one that signs.
const LoginCertFile = "login/id-cert.pub"

// LoginPubFile is the public half of the owner's login key, which ssh names as its IdentityFile. It is here for the same reason
// as [LoginCertFile].
const LoginPubFile = "login/id.pub"

// LoginHeadFile is the record of the policy head that the login certificate was built from, beside the certificate. `ensure`
// reads it to skip a read of the head.
const LoginHeadFile = "login/id-cert.head"

// LoginHeadRecord is the content of [LoginHeadFile] for the head with this version and hash. It is the 1 spelling of the
// record, so that a reader compares bytes.
func LoginHeadRecord(version uint64, hash string) []byte {
	return []byte(strconv.FormatUint(version, 10) + " " + hash + "\n")
}

// ErrSameDirectory is --state and --agent-dir naming 1 directory, which would make the agent share the owner's lock and put
// the agent's files in the directory that holds the owner's keys.
var ErrSameDirectory = errors.New("the owner state directory and the agent directory are the same directory. Name another with --state or --agent-dir")

type Paths struct {
	Mode     string
	ModeLock string
	Owner    string
	Agent    string
}

// Resolve finds the paths from the environment: --state and --agent-dir win over TLMACCESS_STATE and TLMACCESS_AGENT_DIR,
// which win over the defaults below $XDG_CONFIG_HOME/tlmaccess or $HOME/.config/tlmaccess. An XDG_CONFIG_HOME that is empty
// or relative is ignored.
func Resolve(getenv func(string) string, ownerFlag, agentFlag string) (Paths, error) {
	config := getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(config) {
		home := getenv("HOME")
		if !filepath.IsAbs(home) {
			return Paths{}, ErrNoConfigDir
		}
		config = filepath.Join(home, ".config")
	}
	base := filepath.Join(config, "tlmaccess")
	named := chosen(getenv, ownerFlag, agentFlag)
	// A path is made absolute here because state.json records paths below the owner directory, and a relative one would
	// name another file when a later command runs from another directory.
	owner, err := filepath.Abs(cmp.Or(named[0].path, filepath.Join(base, "owner")))
	if err != nil {
		return Paths{}, fmt.Errorf("localstate: %w", err)
	}
	agent, err := filepath.Abs(cmp.Or(named[1].path, filepath.Join(config, "tlmaccess-agent")))
	if err != nil {
		return Paths{}, fmt.Errorf("localstate: %w", err)
	}
	if sameDirectory(owner, agent) {
		return Paths{}, ErrSameDirectory
	}
	return Paths{Mode: filepath.Join(base, "mode"), ModeLock: filepath.Join(base, "mode.lock"), Owner: owner, Agent: agent}, nil
}

type namedPath struct{ path, from string }

// chosen are the owner state directory and the agent directory, as [Resolve] takes them from the flags --state and
// --agent-dir or else from TLMACCESS_STATE and TLMACCESS_AGENT_DIR, before any default.
func chosen(getenv func(string) string, ownerFlag, agentFlag string) [2]namedPath {
	pick := func(flag, flagName, env string) namedPath {
		if flag != "" {
			return namedPath{flag, flagName}
		}
		return namedPath{getenv(env), env}
	}
	return [2]namedPath{pick(ownerFlag, "--state", "TLMACCESS_STATE"), pick(agentFlag, "--agent-dir", "TLMACCESS_AGENT_DIR")}
}

// Relative names the flag or the environment variable that gives [Resolve] a relative owner state directory or agent
// directory, or is "" when none does. A call into the app has no working directory of its own, so it refuses such a
// path before Resolve runs.
func Relative(getenv func(string) string, ownerFlag, agentFlag string) string {
	for _, n := range chosen(getenv, ownerFlag, agentFlag) {
		if n.path != "" && !filepath.IsAbs(n.path) {
			return n.from
		}
	}
	return ""
}

func sameDirectory(a, b string) bool { return a == b || Resolved(a) == Resolved(b) }

// Resolved is p, cleaned, with the symbolic links of the part of it that exists followed, so that a directory that is not made
// yet is compared by where it will be made.
func Resolved(p string) string {
	p = filepath.Clean(p)
	rest := ""
	for q := p; ; q = filepath.Dir(q) {
		if real, err := filepath.EvalSymlinks(q); err == nil {
			return filepath.Join(real, rest)
		}
		rest = filepath.Join(filepath.Base(q), rest)
		if filepath.Dir(q) == q {
			return p
		}
	}
}
