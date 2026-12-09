package policydoc

import "github.com/tilism-labs/tilism-access/internal/canon"

// Namespace is the SSHSIG namespace of a policy document. It names the signer role, which is the admin keys of the
// head, so a verifier fixes the keys before anything is parsed.
const Namespace = "tlmaccess-policy"

// List is an array of a document, read-only after it is made. The only ways to make one are the decoder and [NewList];
// the zero value is an empty array.
type List[T any] = canon.List[T]

// NewList returns a List of items. It copies items, so a caller's later writes to the slice do not reach the List.
func NewList[T any](items ...T) List[T] { return canon.NewList(items...) }

type Entry[V any] = canon.Entry[V]

// Entries is an object with arbitrary keys: a list of entries in the order RFC 8785 writes them, with no name twice.
// The only ways to make one are the decoder and [NewEntries].
type Entries[V any] = canon.Entries[V]

// NewEntries returns the entries for pairs, sorted into canonical order. It refuses a name that appears twice with
// [ErrDuplicateKey].
func NewEntries[V any](pairs ...Entry[V]) (Entries[V], error) { return canon.NewEntries(pairs...) }

// Doc is the policy document, and a copy that [Parsed.Doc] hands out cannot write through to the verified document,
// since its fields hold only strings, integers, [List], [Entries] and structs of those. No key may appear twice in the
// document, so a key has 1 role.
type Doc struct {
	Tenant string `bundle:"tenant"`
	// Version steps by exactly 1, and Previous is the hash of the document that this one follows ([Hash]). The first
	// document is version 1 and has no Previous.
	Version  uint64 `bundle:"version"`
	Previous string `bundle:"previous,omitempty"`
	Expires  int64  `bundle:"expires"`

	// AdminKeys sign policy documents and the grants documents of every server, and AdminThreshold of them make the
	// quorum that a change of the admin keys, read keys or threshold needs. The threshold is at most 15, because a
	// signed object carries at most 16 signatures.
	AdminKeys      List[AdminKey] `bundle:"admin_keys,max=16"`
	AdminThreshold uint64         `bundle:"admin_threshold"`
	// ReadKeys are the owner's read keys, 1 for each device. A read key reads every document and revokes agents, so
	// changing them is held to the quorum.
	ReadKeys List[ReadKey] `bundle:"read_keys,omitempty,max=16"`

	// RoutineCA is the key whose certificates the routine grants trust, and RoutineCAOperator says who holds its
	// private half: absent for the vendor, and "customer" for the owner.
	RoutineCA         string `bundle:"routine_ca,omitempty"`
	RoutineCAOperator string `bundle:"routine_ca_operator,omitempty"`
	CAHost            CAHost `bundle:"ca_host,omitempty"`
	NarrowingKey      string `bundle:"narrowing_key,omitempty"`
	// SyncKeys are the coordinator's keys for the sync proof, ecdsa-sha2-nistp384 only. RoutineSyncHours is how long a host keeps
	// routine access without a verified sync, from 1 hour to a year, and absent for never.
	SyncKeys         List[string] `bundle:"sync_keys,omitempty,max=4"`
	RoutineSyncHours uint64       `bundle:"routine_sync_hours,omitempty"`
	BreakGlass       List[string] `bundle:"break_glass,omitempty,max=16"`
	// RevokedHostKeys are host keys that no device trusts for any server, and a device refuses a listed key when it
	// connects.
	RevokedHostKeys List[string] `bundle:"revoked_host_keys,omitempty,max=1024"`

	Hosts       Entries[Host]       `bundle:"hosts,max=4096"`
	Agents      Entries[Agent]      `bundle:"agents,omitempty,max=256"`
	Roles       Entries[Role]       `bundle:"roles,omitempty,max=128"`
	Grants      List[Grant]         `bundle:"grants,omitempty,max=4096"`
	Delegations Entries[Delegation] `bundle:"delegations,omitempty,max=64"`
	Services    Services            `bundle:"services,omitempty"`
}

// AdminKey is an admin key with the owner's name for it. Label is an account name, unique among the admin keys, and
// Kind is "se", "sk", "software", "recovery" or "device", another owner device's key whose signer this device does not
// know.
type AdminKey struct {
	Key   string `bundle:"key"`
	Label string `bundle:"label"`
	Kind  string `bundle:"kind"`
}

// ReadKey is a device's read key, an ECDSA P-384 or P-256 key, and each device has at most 1. SealKey is the device's
// P-256 key that an invite's seal holds the device's reveal nonce E under, absent for a device that opens no seal.
type ReadKey struct {
	Key     string `bundle:"key"`
	Device  string `bundle:"device"`
	SealKey string `bundle:"seal_key,omitempty"`
}

// CAHost names the machine that runs a customer's routine CA, and the key that signs the read and call tokens of its
// CAService calls.
type CAHost struct {
	Name     string `bundle:"name"`
	RelayKey string `bundle:"relay_key"`
}

// Host is what the owner's device needs to compile a host's grants document and to reach the host. No 2 hosts share any
// name or address, since the owner signs a host certificate with the principals this document gives it.
type Host struct {
	Names List[string] `bundle:"names,omitempty,max=16"`
	Addrs List[string] `bundle:"addrs,omitempty,max=16"`
	Port  uint64       `bundle:"port,omitempty"`
	Tags  List[string] `bundle:"tags,omitempty,max=32"`
	// Target is the ssh destination the CLI uses, naming exactly 1 user as user@host. It carries no ssh arguments: a
	// signed list of ssh options would give a recovered device more than it needs to reach a host.
	Target      string `bundle:"target,omitempty"`
	Strict      bool   `bundle:"strict,omitempty"`
	Sudo        bool   `bundle:"sudo,omitempty"`
	RootAccount string `bundle:"root_account,omitempty"`
	// Roles replace a global role's groups and sudo lists on this host. The role has to exist, and its account stays.
	Roles Entries[Role] `bundle:"roles,omitempty,max=128"`
}

// Agent is an agent of the owner: the key it signs in with, and the comma-separated addresses and prefixes its
// certificates are limited to, absent for any.
type Agent struct {
	Key  string `bundle:"key"`
	From string `bundle:"from,omitempty"`
}

// Role is what a role lets an account do: the account the host creates, the groups it joins, and the exact commands it
// may run as root (Sudo) or as another user (SudoAs, by run-as user).
type Role struct {
	Account string                `bundle:"account"`
	Groups  List[string]          `bundle:"groups,omitempty,max=32"`
	Sudo    List[string]          `bundle:"sudo,omitempty,max=128"`
	SudoAs  Entries[List[string]] `bundle:"sudo_as,omitempty,max=16,inner=128"`
}

// Grant says what Who may get as As on On. A grant for an agent is routine, with As a role; approval, where each request
// needs the owner's approval; or envelope, where the routine CA issues bounded root for each of Commands so that a stolen
// CA key cannot open a root shell.
type Grant struct {
	Who      string       `bundle:"who"`
	As       string       `bundle:"as"`
	On       string       `bundle:"on"`
	TTL      uint64       `bundle:"ttl_s,omitempty"`
	Command  string       `bundle:"command,omitempty"`
	Approval string       `bundle:"approval,omitempty"`
	Max      uint64       `bundle:"max_s,omitempty"`
	Envelope bool         `bundle:"envelope,omitempty"`
	Commands List[string] `bundle:"commands,omitempty,max=64"`
}

type GrantKind uint8

const (
	OwnerGrant GrantKind = iota
	ApprovalGrant
	EnvelopeGrant
	RoutineGrant
)

// Kind is the kind of g, meaningful only for a grant that [Parse] has accepted: the owner's, whatever else it sets,
// then an approval grant, then an envelope grant, and any other is routine.
func (g Grant) Kind() GrantKind {
	switch {
	case g.Who == OwnerWho:
		return OwnerGrant
	case g.Approval == "required":
		return ApprovalGrant
	case g.Envelope:
		return EnvelopeGrant
	}
	return RoutineGrant
}

// Delegation is a delegate: keys that sign within a scope until Expires, where a delegated grants document needs Quorum
// of the keys and a certificate needs 1. Host widens nothing, since what a delegation covers is still its Scope's Hosts.
type Delegation struct {
	Keys    List[string] `bundle:"keys,max=16"`
	Quorum  uint64       `bundle:"quorum"`
	Expires int64        `bundle:"expires"`
	Scope   Scope        `bundle:"scope"`
	Host    string       `bundle:"host,omitempty"`
}

// Scope bounds a delegate. Kinds say what it may sign, "cert" or "policy" for delegated grants documents but never a
// policy document, and an empty list of Agents or Commands is no bound while an empty list of Accounts is none allowed.
type Scope struct {
	Hosts    List[string] `bundle:"hosts,max=256"`
	Kinds    List[string] `bundle:"kinds,max=2"`
	Accounts List[string] `bundle:"accounts,omitempty,max=256"`
	Agents   List[string] `bundle:"agents,omitempty,max=64"`
	Commands List[string] `bundle:"commands,omitempty,max=64"`
	MaxTTL   uint64       `bundle:"max_ttl_s,omitempty"`
}

// Services say where the coordinator and the routine CA are. A pin is "sha256:" for the service's certificate or
// "ca-sha256:" for the root that signs it, whose PEM a "ca-sha256:" pin needs and a "sha256:" one refuses.
type Services struct {
	CoordinatorURL  string `bundle:"coordinator_url,omitempty"`
	CoordinatorPin  string `bundle:"coordinator_pin,omitempty"`
	CoordinatorRoot string `bundle:"coordinator_root,omitempty"`
	CAURL           string `bundle:"ca_url,omitempty"`
	CAPin           string `bundle:"ca_pin,omitempty"`
	CARoot          string `bundle:"ca_root,omitempty"`
	// ConsoleURL is the console's origin, which a device opens for a console sign-in. It has no pin, because the device
	// only opens it in the browser.
	ConsoleURL string `bundle:"console_url,omitempty"`
}

// MaxConsoleURL is the longest console_url in bytes, the cap of a console token's site, so that every console a policy
// names can be named in a token.
const MaxConsoleURL = 224
