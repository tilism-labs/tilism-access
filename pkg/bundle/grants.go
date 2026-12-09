package bundle

// Grants is the grants document: what a server's owner, or a delegate within its scope, lets people do on it. A Grants
// is read-only wherever it is copied, and no key may appear twice in the document, so a key has 1 role.
type Grants struct {
	Tenant string `bundle:"tenant"`
	Server string `bundle:"server"`
	// Version steps by the rules of the chain, and Previous is the hash of the grants document that this one follows,
	// as "sha256:" and 64 lower-case hex digits. The first document has no Previous.
	Version  uint64 `bundle:"version"`
	Previous string `bundle:"previous,omitempty"`
	Expires  int64  `bundle:"expires"`
	// ConfirmBy is the Unix time in seconds by which the owner confirms the change on each host that arms it, or the host
	// reverts it. Only an owner document has it, and a delegated document that does is refused
	// ([checkDelegatedNoWindow]).
	ConfirmBy int64 `bundle:"confirm_by,omitempty"`

	// AdminKeys sign grants documents, AdminThreshold of them to a quorum. The threshold is from 1 to the number of
	// admin keys, and at most 15, because a signed object carries at most 16 signatures.
	AdminKeys      List[string] `bundle:"admin_keys,max=16"`
	AdminThreshold uint64       `bundle:"admin_threshold"`
	// RecoveryKeys are the admin keys that the owner designated as recovery keys, each also in AdminKeys in the same
	// encoding. A change to them or to the threshold needs 1 of them among its signers.
	RecoveryKeys List[string] `bundle:"recovery_keys,omitempty,max=4"`
	// ReadKeys are the owner's read keys. One of them signs the revocation of an agent without a touch.
	ReadKeys List[string]   `bundle:"read_keys,omitempty,max=16"`
	Agents   Entries[Agent] `bundle:"agents,omitempty,max=256"`
	// RoutineCA is the key whose certificates the routine principals and bounded lines trust, and RoutineCAOperator
	// says who holds its private half: absent for the vendor, and "customer" for the owner.
	RoutineCA         string `bundle:"routine_ca,omitempty"`
	RoutineCAOperator string `bundle:"routine_ca_operator,omitempty"`
	NarrowingKey      string `bundle:"narrowing_key,omitempty"`
	// SyncKeys are the coordinator's keys for the sync proof, ecdsa-sha2-nistp384 only. RoutineSyncHours is how long the host
	// keeps routine access without a verified sync, and it needs a sync key, since otherwise routine access would always
	// drop.
	SyncKeys         List[string]        `bundle:"sync_keys,omitempty,max=4"`
	RoutineSyncHours uint64              `bundle:"routine_sync_hours,omitempty"`
	Delegations      Entries[Delegation] `bundle:"delegations,omitempty,max=64"`
	Accounts         Entries[Account]    `bundle:"accounts,omitempty,max=256"`
	Roles            Entries[AccessRole] `bundle:"roles,omitempty,max=128"`
	// RootAccount is the one account that root access goes through on a host that does not let root log in. Its only
	// way in is a certificate from an admin or delegate key, never the routine CA.
	RootAccount       string       `bundle:"root_account,omitempty"`
	BreakGlassAccount string       `bundle:"break_glass_account,omitempty"`
	BreakGlass        List[string] `bundle:"break_glass,omitempty,max=16"`
	// HostCert is an OpenSSH host certificate signed by an admin key. HostCertKeep tells the host to keep serving the
	// certificate it has, which a device that can certify no host key sends in place of HostCert. Not both.
	HostCert     string `bundle:"host_cert,omitempty"`
	HostCertKeep bool   `bundle:"host_cert_keep,omitempty"`
}

// NewGrantsDraft returns the canonical bytes of g, which the owner's admin keys sign in [NamespaceGrants], and the
// draft that [ParseDraft] reads from them. It holds g to the rules of [Parse], so a document that it returns is one
// that Parse accepts once it is signed.
func NewGrantsDraft(g Grants) (Draft, []byte, error) { return newDraft(KindGrants, &g) }

// Agent is an agent of the owner: the keys it signs in with. A read key revokes an agent by these keys, and by the
// certificate IDs that name the agent.
type Agent struct {
	Keys List[string] `bundle:"keys,max=4"`
}

// Account is who may log in to one account on the server. Delegated holds the principals that a delegate added, by the
// ID of its delegation, and they grant access only while the document holds that delegation and it has not expired.
type Account struct {
	AdminPrincipals   List[string]          `bundle:"admin_principals,omitempty,max=32"`
	RoutinePrincipals List[string]          `bundle:"routine_principals,omitempty,max=128"`
	Bounded           List[Line]            `bundle:"bounded,omitempty,max=128"`
	Delegated         Entries[List[string]] `bundle:"delegated,omitempty,max=64,inner=4"`
}

// Line is a bounded line: a CA trusted for exactly 1 principal on the account, with sshd options that hold even if the
// CA is compromised. CA is "routine", for the routine CA, or the ID of a delegation that may sign certificates.
type Line struct {
	CA        string `bundle:"ca"`
	Principal string `bundle:"principal"`
	Command   string `bundle:"command,omitempty"`
	From      string `bundle:"from,omitempty"`
}

// AccessRole is what a role lets an account do, with exact commands and no wildcards. A command with no arguments
// allows none, and since sudoers reads a bare command as the command with any arguments, a renderer has to write `cmd
// ""` for it.
type AccessRole struct {
	Account string                `bundle:"account"`
	Groups  List[string]          `bundle:"groups,omitempty,max=32"`
	Sudo    List[string]          `bundle:"sudo,omitempty,max=128"`
	SudoAs  Entries[List[string]] `bundle:"sudo_as,omitempty,max=16,inner=128"`
}

// Delegation is a delegate: keys that sign delegated documents, Quorum of them to a quorum, within a scope. The owner
// granted it by signing the document that holds it, and it lapses at Expires, a Unix time in seconds.
type Delegation struct {
	Keys    List[string]    `bundle:"keys,max=16"`
	Quorum  uint64          `bundle:"quorum"`
	Expires int64           `bundle:"expires"`
	Scope   DelegationScope `bundle:"scope"`
}

// DelegationScope bounds a delegate, and Kinds says what it may sign: "cert" for certificates and "policy" for
// delegated documents. A scope with the policy kind names no account that reaches root, since a policy delegate holds a
// quorum of its own and no admin threshold.
type DelegationScope struct {
	Hosts    List[string] `bundle:"hosts,max=256"`
	Kinds    List[string] `bundle:"kinds,max=2"`
	Accounts List[string] `bundle:"accounts,omitempty,max=256"`
}
