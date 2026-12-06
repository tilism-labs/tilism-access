package hostreport

import (
	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/canon"
	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
)

const (
	// MaxBatch is the most logins, plain logins, claims and static key fingerprints that 1 report holds.
	MaxBatch = 500
	// MaxAppliedReport, MaxLoginReport and MaxClaimReport are the largest report of each kind, in bytes, and the wire
	// caps of pkg/proto are derived from these.
	MaxAppliedReport = 19 << 10
	MaxLoginReport   = 448 << 10
	MaxClaimReport   = 320 << 10

	// MaxRefusals is the most refusal notices that an applied report holds. The `refused` tag of AppliedReport carries
	// the same number, which a tag cannot take from a constant.
	MaxRefusals = 8
	// MaxRefusedText is the longest text of a refusal notice, and MaxRejectedText that of a rejection, in bytes.
	MaxRefusedText  = 300
	MaxRejectedText = 800

	MaxBuild = 128

	maxPort    = 65535
	maxKeyID   = 128
	maxFrom    = 64
	maxTag     = 32
	maxSubject = 64
)

// ValidBuild is whether s may be an applied report's build: 1 to [MaxBuild] bytes of printable ASCII.
func ValidBuild(s string) bool { return names.Text(s, 1, MaxBuild) }

// CapLoginProof is the cap that says that the host's login log proves a login and that the run which built the report
// read that log, so that a reader never takes a broken reader for a quiet host.
const CapLoginProof = "login-proof"

// CapConfirmState is the cap that says that the host takes confirm_by and sets Unconfirmed in every report while it holds an armed
// change. A report without it has an armed state that is unknown, so that a binary older than the field never reads as confirmed.
const CapConfirmState = "confirm-state"

// CapServerAccounts says that the host reports the server's own accounts in ServerAccounts, so that absent means none
// and not unknown.
const CapServerAccounts = "server-accounts"

// CapRoutineCA is the cap that says that the host's routine CA holds a policy head whose routine_ca is its pair's ca_pub,
// and so can sign. Absent never reads as a CA that signs.
const CapRoutineCA = "routine-ca"

// limits returns the caps of a document of at most max bytes and values values, set just over the largest legal report
// of each kind, so a hostile report costs a coordinator no more than a legal one.
func limits(max, values int) canon.Limits {
	return canon.Limits{MaxBytes: max, MaxDepth: 3, MaxKey: 32, MaxString: 2 * MaxRejectedText, MaxEntries: MaxBatch, MaxValues: values, MaxHeld: 8 << 20}
}

// AppliedReport is what a host says about the grants document it runs. Nothing in it is trusted until [VerifyApplied]
// has checked its signature.
type AppliedReport struct {
	// Build is apply's own build ID, an upgrade-skew guard and not an authentication.
	Build string `bundle:"build"`
	// CACustody, CAPub and CARelayPub are the routine CA pair that the host holds, all 3 absent for a host that holds
	// none.
	CACustody  string              `bundle:"ca_custody,omitempty"`
	CAPub      string              `bundle:"ca_pub,omitempty"`
	CARelayPub string              `bundle:"ca_relay_pub,omitempty"`
	Caps       bundle.List[string] `bundle:"caps,omitempty,max=16"`
	// Expired says that the host has dropped the routine and delegated CA lines because the grants document passed its
	// expiry.
	Expired    bool   `bundle:"expired,omitempty"`
	FetcherKey string `bundle:"fetcher_key"`
	Hash       string `bundle:"hash,omitempty"`
	Host       string `bundle:"host"`
	// LoginSeq is the Seq of the latest login report that the host has written. Only a host with [CapLoginProof] gives
	// it.
	LoginSeq uint64 `bundle:"login_seq,omitempty"`
	// Nonce is fresh in every report. A sync proof answers 1 of the last 2.
	Nonce        string                  `bundle:"nonce"`
	Records      string                  `bundle:"records"`
	RecordsCount uint64                  `bundle:"records_count"`
	Refused      bundle.List[Refusal]    `bundle:"refused,omitempty,max=8"`
	RefusedPlain bundle.List[PlainLogin] `bundle:"refused_plain,omitempty,max=16"`
	Rejected     Rejection               `bundle:"rejected,omitempty"`
	// RolledBack says that the host's applied state is older than what it last reported. It stays until a document
	// applies.
	RolledBack bool `bundle:"rolled_back,omitempty"`
	// RoutineAccounts are the accounts that the live generation writes a routine CA line for. Empty means none for a
	// host whose Caps list routine-accounts, and unknown for one that does not.
	RoutineAccounts bundle.List[string] `bundle:"routine_accounts,omitempty,max=64"`
	RoutineDropped  bool                `bundle:"routine_dropped,omitempty"`
	// ServerAccounts are the accounts other than root that the host's render takes as ones the host service did not
	// create, in ascending byte order and each once. Empty means none for a host whose Caps hold [CapServerAccounts] and
	// unknown otherwise; over 64, the host gives the 64 lowest and sets ServerAccountsCut.
	ServerAccounts bundle.List[string] `bundle:"server_accounts,omitempty,max=64"`
	// ServerAccountsCut says that the server may have more such accounts than ServerAccounts holds. It is written only
	// as true, and only with [CapServerAccounts].
	ServerAccountsCut bool `bundle:"server_accounts_cut,omitempty"`
	// TimeMark is the host's high-water mark of the time it has seen, in Unix seconds.
	TimeMark uint64 `bundle:"time_mark"`
	TS       uint64 `bundle:"ts"`
	// Unconfirmed says that the host holds an armed change that is neither confirmed nor reverted, so a revert may still
	// undo the document that the report names. Absent means confirmed only for a host whose Caps hold [CapConfirmState],
	// so a reader asks for the cap before it reads absence as confirmed.
	Unconfirmed bool   `bundle:"unconfirmed,omitempty"`
	Version     uint64 `bundle:"version,omitempty"`
}

type Rejection struct {
	Hash    string `bundle:"hash"`
	Text    string `bundle:"text,omitempty"`
	Version uint64 `bundle:"version"`
}

// KindNetworkDenialResidual is the [Refusal.Kind] of a host whose platform's kernel cannot deny apply network access, a
// documented residual and not a fault. It is the 1 kind that a client shows as information; every other kind, unknown ones
// included, needs a look.
const KindNetworkDenialResidual = "network-denial-residual"

type Refusal struct {
	Kind    string `bundle:"kind,omitempty"`
	Subject string `bundle:"subject,omitempty"`
	Text    string `bundle:"text"`
}

// PlainLogin is a login with a plain key, for which sshd logs no CA or serial.
type PlainLogin struct {
	Count uint64 `bundle:"count"`
	First uint64 `bundle:"first"`
	FP    string `bundle:"fp"`
	Last  uint64 `bundle:"last"`
	User  string `bundle:"user"`
}

type Login struct {
	At     uint64 `bundle:"at"`
	CA     string `bundle:"ca"`
	CertFP string `bundle:"cert_fp,omitempty"`
	From   string `bundle:"from,omitempty"`
	KeyID  string `bundle:"key_id"`
	Port   uint64 `bundle:"port,omitempty"`
	Serial uint64 `bundle:"serial,decimal"`
	User   string `bundle:"user"`
}

// LoginReport holds at most 500 certificate logins that sshd logged since the last report. Apply writes it only for a
// log that proves a login.
type LoginReport struct {
	Host   string             `bundle:"host"`
	Logins bundle.List[Login] `bundle:"logins,omitempty"`
	// Lost is the size of the batch's loss: text of the login log that may hold a login and that no report carries.
	// Only the first report of a batch has it, and a batch with a loss and no login still writes a report, so that the
	// loss surfaces.
	Lost uint64 `bundle:"lost,omitempty"`
	// LostCert is how many of the Lost count named a certificate login, so it is never above Lost.
	LostCert    uint64                  `bundle:"lost_cert,omitempty"`
	PlainLogins bundle.List[PlainLogin] `bundle:"plain_logins,omitempty"`
	// PrevNonEmpty is the Seq of the last earlier report that held a login or had a Lost, and PrevNonEmptyTS its TS, so
	// that the chain runs through every loss. A reader that holds this report but not that one knows a report was
	// dropped.
	PrevNonEmpty   uint64                              `bundle:"prev_nonempty,omitempty"`
	PrevNonEmptyTS uint64                              `bundle:"prev_nonempty_ts,omitempty"`
	Seq            uint64                              `bundle:"seq"`
	StaticKeys     bundle.Entries[bundle.List[string]] `bundle:"static_keys,omitempty"`
	TS             uint64                              `bundle:"ts"`
}

// ClaimReport is what a host whose login log any local process can write sends instead of a [LoginReport]. It is a
// report of its own so that no reader counts a claim as a login.
type ClaimReport struct {
	Claims  bundle.List[Login] `bundle:"claims"`
	Dropped uint64             `bundle:"dropped,omitempty"`
	Host    string             `bundle:"host"`
	TS      uint64             `bundle:"ts"`
}

// DecodeApplied decodes raw as an applied report and holds it to the rules of the format. It reads bytes that nobody
// has checked, so a coordinator calls [VerifyApplied] and apply calls this on what it has built.
func DecodeApplied(raw []byte) (AppliedReport, error) {
	// The largest legal report with a login_seq holds 301 values.
	return canon.DecodeChecked(raw, limits(MaxAppliedReport, 304), AppliedReport.validate)
}

// DecodeLogins is [DecodeApplied] for a login report. Its 8,600 values are 500 logins of 9 values, 500 plain logins of
// 6, and 1,000 for static_keys, which holds at most 500 accounts and 500 fingerprints.
func DecodeLogins(raw []byte) (LoginReport, error) {
	return canon.DecodeChecked(raw, limits(MaxLoginReport, 8_600), LoginReport.validate)
}

func DecodeClaims(raw []byte) (ClaimReport, error) {
	return canon.DecodeChecked(raw, limits(MaxClaimReport, 4_600), ClaimReport.validate)
}

func (r AppliedReport) validate() error {
	switch {
	case !ValidBuild(r.Build):
		return invalid("build is not 1 to %d printable characters", MaxBuild)
	case !bundle.ValidServer(r.Host):
		return refuse(bundle.ErrName, "host %s", quote(r.Host))
	case !names.ValidHex32(r.Nonce):
		return invalid("nonce %s is not 64 hex digits", quote(r.Nonce))
	case (r.Hash == "") != (r.Version == 0):
		return invalid("hash and version are given together or not at all")
	case r.LoginSeq != 0 && !canon.ListHas(r.Caps, CapLoginProof):
		return invalid("login_seq is given without the cap %s", CapLoginProof)
	case r.ServerAccounts.Len() != 0 && !canon.ListHas(r.Caps, CapServerAccounts):
		return invalid("server_accounts is given without the cap %s", CapServerAccounts)
	case r.ServerAccountsCut && !canon.ListHas(r.Caps, CapServerAccounts):
		return invalid("server_accounts_cut is given without the cap %s", CapServerAccounts)
	case r.Hash != "" && !names.ValidPreviousHash(r.Hash):
		return invalid("hash %s is not sha256: and 64 hex digits", quote(r.Hash))
	case !names.ValidPreviousHash(r.Records):
		return invalid("records %s is not sha256: and 64 hex digits", quote(r.Records))
	}
	if k, err := names.KeyLine(r.FetcherKey); err != nil {
		return err
	} else if k.Type() != ssh.KeyAlgoED25519 {
		return refuse(bundle.ErrKey, "fetcher_key is a %s key, and sync's is ed25519", k.Type())
	}
	if _, err := r.CAKeys(); err != nil {
		return err
	}
	// Every reader takes the routine-ca cap, so a cap without the pair is not refused here. The coordinator reads it with
	// the pair or not at all.
	for _, c := range r.Caps.All() {
		if !names.Text(c, 1, maxTag) {
			return invalid("a cap is not 1 to %d printable characters", maxTag)
		}
	}
	for _, a := range r.RoutineAccounts.All() {
		if !names.ValidAccount(a) {
			return refuse(bundle.ErrName, "routine account %s", quote(a))
		}
	}
	if err := validServerAccounts(r.ServerAccounts); err != nil {
		return err
	}
	for _, f := range r.Refused.All() {
		if !names.Text(f.Kind, 0, maxTag) || !names.Text(f.Subject, 0, maxSubject) || !names.Text(f.Text, 1, MaxRefusedText) {
			return invalid("a refusal has a kind, a subject or a text outside its length or printable characters")
		}
	}
	for _, p := range r.RefusedPlain.All() {
		if err := p.validate(); err != nil {
			return err
		}
	}
	if j := r.Rejected; j != (Rejection{}) {
		if j.Version == 0 || !names.ValidPreviousHash(j.Hash) || !names.Text(j.Text, 0, MaxRejectedText) {
			return invalid("rejected has no version, a hash that is not sha256: and 64 hex digits, or a text over %d characters", MaxRejectedText)
		}
	}
	return nil
}

// CAKeys is the routine CA pair that r reports, and the zero CAKeys for none, by the rules of [ParseCAKeys] with the
// fetcher_key as the report's other key.
func (r AppliedReport) CAKeys() (CAKeys, error) {
	fetcher, err := names.KeyLine(r.FetcherKey)
	if err != nil {
		return CAKeys{}, err
	}
	return ParseCAKeys(r.CACustody, r.CAPub, r.CARelayPub, fetcher)
}

func (r *AppliedReport) SetCAKeys(k CAKeys) { r.CACustody, r.CAPub, r.CARelayPub = k.Lines() }

// validServerAccounts checks the list of a report's server accounts. An entry that is not an account name is
// [bundle.ErrName], and a list that is not in ascending byte order, or that holds an entry twice, is [bundle.ErrInvalid].
func validServerAccounts(accounts bundle.List[string]) error {
	for i, a := range accounts.All() {
		if !names.ValidAccount(a) {
			return refuse(bundle.ErrName, "server account %s", quote(a))
		}
		if i > 0 && a <= accounts.At(i-1) {
			return invalid("server account %s is not above the one before it", quote(a))
		}
	}
	return nil
}

func (r LoginReport) validate() error {
	switch {
	case !bundle.ValidServer(r.Host):
		return refuse(bundle.ErrName, "host %s", quote(r.Host))
	case r.PrevNonEmpty >= r.Seq: // also refuses a seq of 0, which is below every prev_nonempty
		return invalid("seq is 0, or prev_nonempty is not below it")
	case (r.PrevNonEmpty == 0) != (r.PrevNonEmptyTS == 0):
		return invalid("prev_nonempty and prev_nonempty_ts are given together or not at all")
	case r.LostCert > r.Lost: // also refuses a lost_cert without a lost, which is 0
		return invalid("lost_cert is given without lost, or is above it")
	}
	for _, l := range r.Logins.All() {
		if err := l.validate(); err != nil {
			return err
		}
	}
	for _, p := range r.PlainLogins.All() {
		if err := p.validate(); err != nil {
			return err
		}
	}
	total := 0
	for e := range r.StaticKeys.All() {
		if !names.ValidAccount(e.Name) {
			return refuse(bundle.ErrName, "static_keys account %s", quote(e.Name))
		}
		for _, fp := range e.Value.All() {
			if total++; total > MaxBatch {
				return refuse(bundle.ErrLimit, "static_keys holds over %d fingerprints", MaxBatch)
			}
			if !names.ValidFingerprint(fp) {
				return invalid("static_keys fingerprint %s is not SHA256: and 43 base64 characters", quote(fp))
			}
		}
	}
	return nil
}

func (r ClaimReport) validate() error {
	if !bundle.ValidServer(r.Host) {
		return refuse(bundle.ErrName, "host %s", quote(r.Host))
	}
	for _, l := range r.Claims.All() {
		if err := l.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (l Login) validate() error {
	switch {
	case !names.ValidFingerprint(l.CA) || (l.CertFP != "" && !names.ValidFingerprint(l.CertFP)):
		return invalid("ca or cert_fp is not SHA256: and 43 base64 characters")
	case !names.ValidAccount(l.User):
		return refuse(bundle.ErrName, "user %s", quote(l.User))
	case !names.Text(l.KeyID, 1, maxKeyID) || !names.Text(l.From, 0, maxFrom):
		return invalid("key_id or from is outside its length or printable characters")
	case l.Port > maxPort:
		return invalid("port %d is over %d", l.Port, maxPort)
	}
	return nil
}

func (p PlainLogin) validate() error {
	switch {
	case !names.ValidFingerprint(p.FP):
		return invalid("fp %s is not SHA256: and 43 base64 characters", quote(p.FP))
	case !names.ValidAccount(p.User):
		return refuse(bundle.ErrName, "user %s", quote(p.User))
	case p.Count == 0 || p.First > p.Last:
		return invalid("count is 0, or first is after last")
	}
	return nil
}

func invalid(format string, args ...any) error {
	return canon.Refuse(bundle.ErrInvalid, format, args...)
}

func refuse(sentinel error, format string, args ...any) error {
	return canon.Refuse(sentinel, format, args...)
}

func quote(s string) string { return canon.Quote([]byte(s)) }
