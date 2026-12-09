package policydoc

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/bundle"
	"github.com/tilism-labs/tilism-access/pkg/sshsig"
)

// secretID is what 2 key lines for the same secret share, a key and its FIDO twin included. A line that is not a key has
// the id "", which no signer has, so such a line counts toward nothing.
func secretID(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return ""
	}
	return sshsig.SecretID(k)
}

// encodingOf is the wire form of the key on line, which is what a verifier trusts. A line that is not a key has the
// encoding "".
func encodingOf(line string) string {
	k, err := names.KeyLine(line)
	if err != nil {
		return ""
	}
	return string(k.Marshal())
}

// AdminView is what a signer shows an owner about the admin keys: each key by its encoding, with its label and kind. It is
// the encoding and not the identity, because a verifier trusts exact encodings, so rewriting a key as its FIDO twin takes
// the key's vote away.
func AdminView(d Doc) []string {
	ids := make([]string, 0, d.AdminKeys.Len())
	for _, k := range d.AdminKeys.All() {
		ids = append(ids, encodingOf(k.Key)+" "+k.Label+" "+k.Kind)
	}
	slices.Sort(ids)
	return ids
}

// ReadView is each read key with the device that holds it and its seal key, because a swapped seal key hands every later
// invite's secret to whoever holds its private half.
func ReadView(d Doc) []string {
	ids := make([]string, 0, d.ReadKeys.Len())
	for _, k := range d.ReadKeys.All() {
		ids = append(ids, secretID(k.Key)+" "+k.Device+" "+k.SealKey)
	}
	slices.Sort(ids)
	return ids
}

// DroppedRevokedHostKeys are the revoked host keys of head that next lacks, in head's order, compared by key identity so that
// a key whose comment changes is not dropped. [Need] costs head's threshold for any of them.
func DroppedRevokedHostKeys(head, next Doc) []string {
	kept := map[string]bool{}
	for _, k := range next.RevokedHostKeys.All() {
		kept[secretID(k)] = true
	}
	var dropped []string
	for _, k := range head.RevokedHostKeys.All() {
		if !kept[secretID(k)] {
			dropped = append(dropped, k)
		}
	}
	return dropped
}

func BreakGlassView(d Doc) []string {
	ids := make([]string, 0, d.BreakGlass.Len())
	for _, k := range d.BreakGlass.All() {
		ids = append(ids, secretID(k))
	}
	slices.Sort(ids)
	return ids
}

// ownerCoverage is, for each account that the owner's grants name, the hosts among those of index that the grants cover, as
// a bit for each host. It reads a grant's target through an index of the hosts by tag, which saves about 500 million
// comparisons at the caps.
func ownerCoverage(d Doc, index map[string]int) map[string][]uint64 {
	words := (len(index) + 63) / 64
	byTag := map[string][]int{}
	for e := range d.Hosts.All() {
		if i, ok := index[e.Name]; ok {
			for _, t := range e.Value.Tags.All() {
				byTag[t] = append(byTag[t], i)
			}
		}
	}
	cov := map[string][]uint64{}
	for _, g := range d.Grants.All() {
		if g.Who != OwnerWho {
			continue
		}
		bits := cov[g.As]
		if bits == nil {
			bits = make([]uint64, words)
			cov[g.As] = bits
		}
		set := func(i int) { bits[i/64] |= 1 << (i % 64) }
		if tag, ok := strings.CutPrefix(g.On, "tag:"); ok {
			for _, i := range byTag[tag] {
				set(i)
			}
		} else if g.On == "*" {
			for _, i := range index {
				set(i)
			}
		} else if i, ok := index[g.On]; ok {
			set(i)
		}
	}
	return cov
}

// OwnerGrantsMove reports whether the owner's grants give or take an account's admin principals on a host that both
// documents have, or give them on a host that only next has. A host that only next has counts because 1 document can
// remove a host and the next re-add it under a tag that an owner grant names.
func OwnerGrantsMove(head, next Doc) bool {
	common, added := map[string]int{}, map[string]int{}
	for e := range head.Hosts.All() {
		if _, ok := next.Hosts.Get(e.Name); ok {
			common[e.Name] = len(common)
		}
	}
	for e := range next.Hosts.All() {
		if _, ok := head.Hosts.Get(e.Name); !ok {
			added[e.Name] = len(added)
		}
	}
	for _, bits := range ownerCoverage(next, added) {
		if !sameBits(bits, nil) {
			return true
		}
	}
	h, n := ownerCoverage(head, common), ownerCoverage(next, common)
	for account, bits := range h {
		if !sameBits(bits, n[account]) {
			return true
		}
	}
	for account, bits := range n {
		if _, both := h[account]; !both && !sameBits(bits, nil) {
			return true
		}
	}
	return false
}

func sameBits(a, b []uint64) bool {
	for i := range max(len(a), len(b)) {
		var wa, wb uint64
		if i < len(a) {
			wa = a[i]
		}
		if i < len(b) {
			wb = b[i]
		}
		if wa != wb {
			return false
		}
	}
	return true
}

// Need is how many distinct admin keys of head must sign next: head's threshold when next changes what can take over a
// host (the admin keys by encoding, read keys, break-glass keys, owner's grants or threshold), drops a revoked host key or
// changes the services' console_url, and 1 for any other change. A raise of the threshold costs head's threshold too, or a
// thief with 1 key could make the owner's next change need the thief's own signature.
func Need(head, next Doc) int {
	if AdminsChange(head, next) || !slices.Equal(ReadView(head), ReadView(next)) ||
		!slices.Equal(BreakGlassView(head), BreakGlassView(next)) || OwnerGrantsMove(head, next) ||
		len(DroppedRevokedHostKeys(head, next)) > 0 || head.Services.ConsoleURL != next.Services.ConsoleURL {
		return int(head.AdminThreshold) //nolint:gosec // the threshold is at most 15
	}
	return 1
}

// AdminsChange reports whether the admin keys, by [AdminView], or the threshold differ from head to next.
func AdminsChange(head, next Doc) bool {
	return next.AdminThreshold != head.AdminThreshold || !slices.Equal(AdminView(head), AdminView(next))
}

// KindRecovery is the kind of an admin key that is a recovery key. It is the owner's signed designation of the key's
// role, and no claim about its storage.
const KindRecovery = "recovery"

// KindSoftware is the kind of an admin key that the owner's tool recorded as a key in a file. Like every kind but
// recovery, it is the signer's own report, so it may only take trust away, as [ClosureKeys] does.
const KindSoftware = "software"

// RecoveryKeys are the key lines of d's admin keys of kind recovery, in the order of the document. A document with none
// gives an empty list, which an absent `recovery_keys` equals.
func (d Doc) RecoveryKeys() []string { return d.keysOfKind(KindRecovery) }

func (d Doc) keysOfKind(kind string) []string {
	var lines []string
	for _, k := range d.AdminKeys.All() {
		if k.Kind == kind {
			lines = append(lines, k.Key)
		}
	}
	return lines
}

func adminLines(d Doc) []string {
	lines := make([]string, 0, d.AdminKeys.Len())
	for _, k := range d.AdminKeys.All() {
		lines = append(lines, k.Key)
	}
	return lines
}

// Shortfall returns nil when signers meet all 3 counts for the change from head to next, and otherwise a [*ShortError] for
// the first they fail: [Need] admin keys of head by identity, a recovery key of head when the change is against the
// recovery keys, changes the services' console_url, or next has one and head has none, and next's threshold of next's own
// admin keys by encoding when the admin keys or threshold differ. It reads no signature and admits nothing.
func Shortfall(head, next Doc, signers []ssh.PublicKey) error {
	if got, need := signedBy(signers, adminLines(head)), Need(head, next); got < need {
		return short(1, "%d admin keys of the head signed, and this change needs %d", got, need)
	}
	recovery := lineKeys(head.RecoveryKeys())
	if !bundle.RecoveryQuorum(signers, recovery, lineKeys(next.RecoveryKeys()), int(head.AdminThreshold), int(next.AdminThreshold)) { //nolint:gosec // the threshold is at most 15
		if len(recovery) == 0 {
			return short(2, "the head has no recovery key to sign, and a document that follows it can't designate one")
		}
		return short(2, "no recovery key of the head signed, and a change against the recovery keys needs one")
	}
	if len(recovery) > 0 && head.Services.ConsoleURL != next.Services.ConsoleURL && signedBy(signers, head.RecoveryKeys()) == 0 {
		return short(2, "no recovery key of the head signed, and a change of the console_url needs one")
	}
	if AdminsChange(head, next) {
		if got := signedByEncoding(signers, adminLines(next)); got < int(next.AdminThreshold) { //nolint:gosec // the threshold is at most 15
			return short(3, "%d of the document's own admin keys signed, and its new threshold is %d", got, next.AdminThreshold)
		}
	}
	return nil
}

// ShortError is the refusal of [Shortfall], an [ErrQuorum] that names the count that the signers fail, so that a caller can
// say which key must sign without reading the message. Count is 1, 2 or 3: too few admin keys of the head, no recovery key
// of the head, or too few of the document's own admin keys. For a closure ([ClosureShortfall]) it is 1: too few closing
// keys signed.
type ShortError struct {
	Count  int
	detail string
}

func (e *ShortError) Error() string { return ErrQuorum.Error() + ": " + e.detail }
func (e *ShortError) Unwrap() error { return ErrQuorum }

func short(count int, format string, args ...any) error {
	return &ShortError{Count: count, detail: fmt.Sprintf(format, args...)}
}

// ClosureKeys returns the keys trusted to sign a closure of head: its admin keys of a kind other than recovery and
// [KindSoftware], by identity, in the order of the document. A closure needs a device's approval behind its platform's
// prompt, so a signature by a recovery key or a key file is [sshsig.ErrUntrustedKey] under these keys, while
// [NamespaceKeys] keeps both.
func ClosureKeys(head Doc) []ssh.PublicKey { return lineKeys(closureLines(head)) }

// closureLines are the key lines of [ClosureKeys]. A key is left out by identity when any of its entries is a recovery
// key or a key file, so that no second spelling of it counts.
func closureLines(head Doc) []string {
	return outside(adminLines(head), append(head.RecoveryKeys(), head.keysOfKind(KindSoftware)...))
}

// ClosureShortfall is the need of a closure of head: at least head's admin_threshold of the keys of [ClosureKeys],
// counted by identity, and no recovery key and no key of kind software counts or is needed. A head whose closing keys
// number fewer than its threshold is an [ErrCannotClose] whatever signers holds, nil included, and signers that fall
// short are a [*ShortError] of count 1. A caller tells them apart with errors.Is on [ErrQuorum] and [ErrCannotClose].
func ClosureShortfall(head Doc, signers []ssh.PublicKey) error {
	return closureShortfall(closureLines(head), int(head.AdminThreshold), signers) //nolint:gosec // the threshold is at most 15
}

// closureShortfall is the count of a closure's need: threshold of the keys of trusted, counted by identity with
// [signedBy]. Whether the need can be met at all is decided first, so that a line that is no key can stand for none.
func closureShortfall(trusted []string, threshold int, signers []ssh.PublicKey) error {
	if have := signedBy(lineKeys(trusted), trusted); threshold < 1 || have < threshold {
		return fmt.Errorf("%w: %d admin keys are closing keys, which are neither recovery keys nor key files, and the threshold is %d", ErrCannotClose, have, threshold)
	}
	if got := signedBy(signers, trusted); got < threshold {
		return short(1, "%d closing keys signed, and closing needs %d", got, threshold)
	}
	return nil
}

func outside(lines, left []string) []string {
	ids := map[string]bool{}
	for _, l := range left {
		ids[secretID(l)] = true
	}
	var kept []string
	for _, l := range lines {
		if !ids[secretID(l)] {
			kept = append(kept, l)
		}
	}
	return kept
}

// NamespaceKeys returns the keys that may sign the document after head in [Namespace]: head's admin keys, in the order of
// the document. A caller that filters signatures by these keys compares encodings, as the verifier trusts them, so the
// FIDO twin of an admin key never reaches Check.
func NamespaceKeys(head Doc) []ssh.PublicKey { return lineKeys(adminLines(head)) }

// lineKeys are the keys of key lines of a document, in their order. A line that is not 1 key, which only a hand-built
// Doc has, is left out.
func lineKeys(lines []string) []ssh.PublicKey {
	var keys []ssh.PublicKey
	for _, line := range lines {
		if k, err := names.KeyLine(line); err == nil {
			keys = append(keys, k)
		}
	}
	return keys
}

// signedBy counts the keys that signed among the key lines, each secret once.
func signedBy(signers []ssh.PublicKey, lines []string) int {
	admin := map[string]bool{}
	for _, l := range lines {
		admin[secretID(l)] = true
	}
	counted := map[string]bool{}
	for _, s := range signers {
		if id := sshsig.SecretID(s); admin[id] {
			counted[id] = true
		}
	}
	return len(counted)
}

// signedByEncoding counts the keys that signed among the key lines by their exact encodings, so the FIDO twin of a key on
// a line does not count for it.
func signedByEncoding(signers []ssh.PublicKey, lines []string) int {
	listed := map[string]bool{}
	for _, l := range lines {
		listed[encodingOf(l)] = true
	}
	counted := map[string]bool{}
	for _, s := range signers {
		if e := string(s.Marshal()); listed[e] {
			counted[e] = true
		}
	}
	return len(counted)
}

func expiry(d Doc, now time.Time) error {
	if exp := time.Unix(d.Expires, 0); !now.Before(exp) {
		return refuseAt("expires", ErrExpired, "%s has passed", exp.UTC().Format(time.RFC3339))
	}
	return nil
}

func followsHead(head, next Parsed) error {
	h, n := head.Doc(), next.Doc()
	switch {
	case n.Tenant != h.Tenant:
		return refuseAt("tenant", ErrChain, "%s, and the head's is %s", quote(n.Tenant), quote(h.Tenant))
	case n.Version != h.Version+1:
		return refuseAt("version", ErrChain, "%d after the head's version %d", n.Version, h.Version)
	case n.Previous != head.Hash():
		return refuseAt("previous", ErrChain, "%s, and the head's hash is %s", quote(n.Previous), head.Hash())
	}
	return nil
}

func signedByQuorum(head, next Parsed) error {
	return Shortfall(head.Doc(), next.Doc(), next.Keys())
}

// checkWalk is [Check] without the expiry of next, for a reader that follows the policy chain. A version that expired
// after a later one superseded it must not stop a reader that was offline for that time, so [Follower.Head] is what
// refuses an expired head.
func checkWalk(head, next Parsed) error {
	if err := followsHead(head, next); err != nil {
		return err
	}
	return signedByQuorum(head, next)
}

// Check holds next to the rules that depend on head: the same tenant, the version after head's, a previous that is head's
// hash, an expiry after now, and signers that meet the 3 counts of [Shortfall]. The caller has admitted next by [Admit]
// under head's [NamespaceKeys]. The signer count is the last refusal, so [ErrQuorum] means every other check passed.
func Check(head, next Parsed, now time.Time) error {
	if err := followsHead(head, next); err != nil {
		return err
	}
	if err := expiry(next.Doc(), now); err != nil {
		return err
	}
	return signedByQuorum(head, next)
}

// Anchor is what a tenant first trusted, the admin keys and threshold that enrolment wrote, against which a first
// document is checked. Version and Hash name the document those keys come from, or are zero to admit the tenant's version
// 1 document whatever its hash.
type Anchor struct {
	Keys      []string
	Threshold int
	Version   uint64
	Hash      string
}

func keysOf(lines []string) ([]ssh.PublicKey, error) {
	keys := make([]ssh.PublicKey, 0, len(lines))
	for i, line := range lines {
		k, err := names.KeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", i, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// CheckAnchor refuses an anchor that [CheckFirst] would not count. A bad key line, a repeated secret or a refused key type is [ErrKey], more than
// [bundle.MaxAdminKeys] keys is [ErrLimit], and a threshold that no quorum can meet is [ErrQuorum]. A version without its document's hash, or a
// hash without a version, is [ErrInvalid].
func CheckAnchor(a Anchor) error {
	keys, err := keysOf(a.Keys)
	if err != nil {
		return fmt.Errorf("anchor: %w", err)
	}
	err = bundle.CheckSigners(keys, a.Threshold)
	if errors.Is(err, bundle.ErrInvalid) {
		return refuse(ErrQuorum, "the anchor: %v", err)
	}
	if err != nil {
		return err
	}
	if (a.Version == 0) != (a.Hash == "") || (a.Hash != "" && !names.ValidPreviousHash(a.Hash)) {
		return refuse(ErrInvalid, "the anchor's version is %d and its hash is %s, and a version goes with its document's hash, sha256: and 64 hex digits", a.Version, quote(a.Hash))
	}
	return nil
}

// CheckRecoveryIdentities refuses 2 recovery keys of 1 identity ([sshsig.SecretID]), a recovery key that is not an admin
// key but has an admin key's identity, and one with a read key's identity, so a key keeps 1 role. A nil key panics.
func CheckRecoveryIdentities(admin, read, recovery []ssh.PublicKey) error {
	adminEncodings := map[string]bool{}
	adminSecrets := map[string]bool{}
	for _, k := range admin {
		adminEncodings[string(k.Marshal())] = true
		adminSecrets[sshsig.SecretID(k)] = true
	}
	readSecrets := map[string]bool{}
	for _, k := range read {
		readSecrets[sshsig.SecretID(k)] = true
	}
	seen := map[string]bool{}
	for i, k := range recovery {
		id := sshsig.SecretID(k)
		if seen[id] {
			return fmt.Errorf("recovery_keys %d has the identity of an earlier recovery key", i)
		}
		seen[id] = true
		switch {
		case !adminEncodings[string(k.Marshal())] && adminSecrets[id]:
			return fmt.Errorf("recovery_keys %d is no admin key and has the identity of 1", i)
		case readSecrets[id]:
			return fmt.Errorf("recovery_keys %d has the identity of a read key", i)
		}
	}
	return nil
}

// MaxAnchorReadKeys is the most read keys that an anchor holds. The sign-up's claims and its wire check read it here, so
// that the 3 agree on a legal anchor.
const MaxAnchorReadKeys = 4

// CheckAnchorReadKeys refuses read keys that a coordinator may not hold in a tenant's anchor, after running [CheckAnchor] and
// returning its error. More than 4 lines is [ErrLimit]. A line that is no key line, is not ecdsa-sha2-nistp384 or
// ecdsa-sha2-nistp256, or is 1 secret with another line or a key of a.Keys is [ErrKey].
func CheckAnchorReadKeys(a Anchor, lines []string) error {
	if err := CheckAnchor(a); err != nil {
		return err
	}
	if len(lines) > MaxAnchorReadKeys {
		return refuse(ErrLimit, "%d read keys, over the %d that an anchor may hold", len(lines), MaxAnchorReadKeys)
	}
	taken := map[string]string{}
	for _, line := range a.Keys {
		taken[secretID(line)] = "an admin key of the anchor"
	}
	for i, line := range lines {
		k, err := names.KeyLine(line)
		if err != nil {
			return fmt.Errorf("read key %d: %w", i, err)
		}
		if !names.ReadKey.Allows(k) {
			return refuse(ErrKey, "read key %d is %s, and a read key is %s", i, quote(k.Type()), names.ReadKey.Wanted())
		}
		id := sshsig.SecretID(k)
		if role, dup := taken[id]; dup {
			return refuse(ErrKey, "read key %d is the same key as %s, and a key has 1 role", i, role)
		}
		taken[id] = fmt.Sprintf("read key %d", i)
	}
	return nil
}

// holdsAdminsOf reports whether a's keys and threshold are d's admin keys and threshold, the keys in any order.
// Otherwise [CheckFirst] would count a quorum of keys that the document does not hold.
func holdsAdminsOf(a Anchor, d Doc) bool {
	anchored, err := keysOf(a.Keys)
	if err != nil || a.Threshold != int(d.AdminThreshold) { //nolint:gosec // the threshold is at most 15
		return false
	}
	return slices.Equal(encodings(anchored), encodings(NamespaceKeys(d)))
}

func encodings(keys []ssh.PublicKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, string(k.Marshal()))
	}
	slices.Sort(out)
	return out
}

// CheckFirst is [Check] for the document an anchor admits: version 1, or the version and hash that the anchor names. The
// anchor's threshold of its keys and the document's own threshold of its admin keys must both sign. [CheckAnchor] runs
// first and the signer counts last, so [ErrQuorum] means every other check passed.
func CheckFirst(next Parsed, anchor Anchor, now time.Time) error {
	if err := CheckAnchor(anchor); err != nil {
		return err
	}
	n := next.Doc()
	if want := max(anchor.Version, 1); n.Version != want {
		return refuseAt("version", ErrChain, "%d, and the anchor admits version %d", n.Version, want)
	}
	if anchor.Hash != "" && next.Hash() != anchor.Hash {
		return refuse(ErrChain, "the document hashes to %s, and the anchor names %s", next.Hash(), anchor.Hash)
	}
	if anchor.Hash != "" && !holdsAdminsOf(anchor, n) {
		return refuse(ErrInvalid, "the anchor's keys and threshold are not the admin keys and threshold of the version %d document that it names", n.Version)
	}
	if anchor.Hash == "" {
		if err := expiry(n, now); err != nil {
			return err
		}
	}
	if got := signedBy(next.Keys(), anchor.Keys); got < anchor.Threshold {
		return refuse(ErrQuorum, "%d keys of the anchor signed, and its threshold is %d", got, anchor.Threshold)
	}
	if got := signedBy(next.Keys(), adminLines(n)); got < int(n.AdminThreshold) { //nolint:gosec // the threshold is at most 15
		return refuse(ErrQuorum, "%d of the document's own admin keys signed, and its threshold is %d", got, n.AdminThreshold)
	}
	return nil
}
