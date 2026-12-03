package ownerv1

import (
	"errors"
	"fmt"

	"github.com/tilism-labs/tilism-access/internal/names"
	"github.com/tilism-labs/tilism-access/pkg/agentdoc"
	commonv1 "github.com/tilism-labs/tilism-access/pkg/proto/common/v1"
	"github.com/tilism-labs/tilism-access/pkg/readauth"
)

const (
	maxJoinRequestDoc  = 2 << 10
	maxJoinRequests    = 16
	proofBytes         = 32
	maxJoinBlocks      = 64
	maxSignInMethods   = 64
	maxMethodChanges   = 100
	maxMethodChangeDoc = 2 << 10
	maxClosureDoc      = 2 << 10
	maxPasskeyLabel    = 64
)

func (x *CreateJoinRequestRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetRequest(), maxJoinRequestDoc)
}

// Validate refuses what [CheckUpload] refuses for the request's state, and a state that is not a known value.
func (x *CreateJoinRequestResponse) Validate() error {
	return checkJoinUpload(x.GetVerdict(), x.Refusal, x.State)
}

// Validate refuses what [CheckUpload] refuses for the request's state, and a state that is not a known value.
func (x *AnswerJoinRequestResponse) Validate() error {
	return checkJoinUpload(x.GetVerdict(), x.Refusal, x.State)
}

// Validate refuses what [CheckUpload] refuses for the request's state, and a state that is not a known value.
func (x *RevealJoinRequestResponse) Validate() error {
	return checkJoinUpload(x.GetVerdict(), x.Refusal, x.State)
}

// checkJoinUpload is the rule of the 3 answers of a join request upload: a verdict and a refusal that agree, and a known
// state that is set exactly when the upload is not refused.
func checkJoinUpload(v UploadVerdict, refusal *Refusal, state *JoinRequestState) error {
	if err := CheckUpload(v, refusal, "state", state != nil); err != nil {
		return err
	}
	if state == nil {
		return nil
	}
	return CheckEnum("state", int32(*state), JoinRequestState_name)
}

// Validate refuses a request document that is missing or over its cap, an unknown state, an answer, a reveal or a proof
// that is not 32 bytes or that the state does not allow, and an identity that [JoinIdentity.Validate] refuses. An
// absent request is refused as one with no document.
func (x *StoredJoinRequest) Validate() error {
	if x == nil {
		return errors.New("request: payload is empty")
	}
	if err := commonv1.ValidateSigned(x.GetRequest(), maxJoinRequestDoc); err != nil {
		return fmt.Errorf("request: %w", err)
	}
	if err := CheckEnum("state", int32(x.GetState()), JoinRequestState_name); err != nil {
		return err
	}
	s := x.GetState()
	early := s == JoinRequestState_JOIN_REQUEST_STATE_OPEN || s == JoinRequestState_JOIN_REQUEST_STATE_ANSWERED
	if err := firstError(
		checkNonce("answer", x.Answer, x.Answer != nil, agentdoc.NonceSize),
		checkNonce("reveal", x.Reveal, x.Reveal != nil, agentdoc.NonceSize),
		checkNonce("proof", x.Proof, x.Proof != nil, proofBytes),
	); err != nil {
		return err
	}
	switch {
	case x.Reveal != nil && x.Answer == nil:
		return errors.New("reveal is set with no answer")
	case x.Proof != nil && x.Reveal == nil:
		return errors.New("proof is set with no reveal")
	case s == JoinRequestState_JOIN_REQUEST_STATE_OPEN && x.Answer != nil:
		return fmt.Errorf("state %s has an answer", s)
	case (s == JoinRequestState_JOIN_REQUEST_STATE_ANSWERED || s == JoinRequestState_JOIN_REQUEST_STATE_REVEALED) && x.Answer == nil:
		return fmt.Errorf("state %s has no answer", s)
	case early && x.Reveal != nil:
		return fmt.Errorf("state %s has a reveal", s)
	case s == JoinRequestState_JOIN_REQUEST_STATE_REVEALED && x.Reveal == nil:
		return fmt.Errorf("state %s has no reveal", s)
	}
	if x.GetIdentity() == nil {
		return errors.New("identity is missing")
	}
	if err := x.GetIdentity().Validate(); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return nil
}

func checkNonce(what string, v []byte, set bool, size int) error {
	if !set {
		return nil
	}
	return checkSize(what, v, size)
}

// Validate refuses more than 16 requests, a request that [StoredJoinRequest.Validate] refuses, and one whose state is not
// live. No requests passes.
func (x *ListJoinRequestsResponse) Validate() error {
	if n := len(x.GetRequests()); n > maxJoinRequests {
		return fmt.Errorf("%d requests, over the %d limit", n, maxJoinRequests)
	}
	for i, r := range x.GetRequests() {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("request %d: %w", i, err)
		}
		if !liveJoin(r.GetState()) {
			return fmt.Errorf("request %d is %s, which is not live", i, r.GetState())
		}
	}
	return nil
}

func liveJoin(s JoinRequestState) bool {
	return s == JoinRequestState_JOIN_REQUEST_STATE_OPEN || s == JoinRequestState_JOIN_REQUEST_STATE_ANSWERED ||
		s == JoinRequestState_JOIN_REQUEST_STATE_REVEALED
}

func (*ListJoinRequestsRequest) Validate() error { return nil }

func (x *GetJoinRequestRequest) Validate() error { return CheckID(x.GetRequestId()) }

func (x *GetJoinRequestResponse) Validate() error { return x.GetRequest().Validate() }

func (x *AnswerJoinRequestRequest) Validate() error {
	return firstError(CheckID(x.GetRequestId()), checkSize("answer", x.GetAnswer(), agentdoc.NonceSize))
}

func (x *RevealJoinRequestRequest) Validate() error {
	return firstError(CheckID(x.GetRequestId()), checkSize("reveal", x.GetReveal(), agentdoc.NonceSize))
}

func (x *CancelJoinRequestRequest) Validate() error {
	return firstError(CheckID(x.GetRequestId()), CheckEnum("reason", int32(x.GetReason()), CancelReason_name))
}

// Validate refuses a state that is not a known value, and a live state, which a cancel never answers.
func (x *CancelJoinRequestResponse) Validate() error {
	if err := CheckEnum("state", int32(x.GetState()), JoinRequestState_name); err != nil {
		return err
	}
	if s := x.GetState(); liveJoin(s) {
		return fmt.Errorf("state %s is one that a cancel never answers", s)
	}
	return nil
}

func (x *ProveJoinRequestRequest) Validate() error {
	return firstError(CheckID(x.GetRequestId()), CheckProof(x.GetProof()))
}

// CheckProof refuses a proof of the role swap that is not exactly 32 bytes, for ProveJoinRequest and for AgentService's
// ProveInvite.
func CheckProof(proof []byte) error { return checkSize("proof", proof, proofBytes) }

func (x *ProveJoinRequestResponse) Validate() error { return CheckVerdict(x.GetVerdict(), x.Refusal) }

// Validate refuses a method_id that is not 32 lowercase hex characters, a method that is not 1 of the 4, and a display
// field outside its grammar or on a method that has none.
func (x *JoinIdentity) Validate() error {
	if err := checkMethodID("method_id", x.GetMethodId()); err != nil {
		return err
	}
	return checkDisplay(x.GetMethod(), x.Email, x.Login, x.PasskeyLabel)
}

// checkDisplay holds the display fields of a listed method to its kind: [checkAddress] for the email and the login, and
// a label for a passkey only and always for it.
func checkDisplay(method string, email, login, label *string) error {
	if err := checkAddress(method, email, login); err != nil {
		return err
	}
	switch {
	case (label != nil) != (method == names.MethodPasskey):
		return errors.New("passkey_label is set exactly for a passkey")
	case label != nil && !names.Text(*label, 1, maxPasskeyLabel):
		return fmt.Errorf("passkey_label is not 1 to %d bytes of printable ASCII", maxPasskeyLabel)
	}
	return nil
}

func checkMethodID(what, id string) error {
	if !names.ValidHex16(id) {
		return fmt.Errorf("%s is not 32 lowercase hex characters", what)
	}
	return nil
}

// checkAddress holds the method to the 4 kinds: an email of its grammar for apple and google only, and a GitHub login
// for github only, each optional.
func checkAddress(method string, email, login *string) error {
	if !names.ValidMethod(method) {
		return fmt.Errorf("method %q is not apple, github, google or passkey", method)
	}
	byEmail := method == names.MethodApple || method == names.MethodGoogle
	switch {
	case email != nil && (!byEmail || !names.ValidEmail(*email)):
		return errors.New("email is outside its grammar or on a method that has none")
	case login != nil && (method != names.MethodGitHub || !names.ValidGitHubLogin(*login)):
		return errors.New("login is outside its grammar or on a method that has none")
	}
	return nil
}

func (x *RedeemJoinCodeRequest) Validate() error {
	return firstError(checkCode(x.GetCode()), checkVerifier(x.GetCodeVerifier()))
}

// Validate refuses a handle outside the challenge grammar, a tenant that is no UUID, a head version or creation time
// outside 1 to 2^53-1, and none or over 16 admin labels.
func (x *RedeemJoinCodeResponse) Validate() error {
	if err := checkCode(x.GetHandle()); err != nil {
		return fmt.Errorf("handle: %w", err)
	}
	if !readauth.ValidTenant(x.GetTenant()) {
		return errors.New("tenant is not a coordinator tenant")
	}
	hash := x.GetHeadHash()
	if err := firstError(CheckTime("head_version", x.GetHeadVersion()), CheckHash("head_hash", &hash),
		CheckCount("admin_labels", len(x.GetAdminLabels()), maxAdminKeys), CheckTime("created_at", x.GetCreatedAt())); err != nil {
		return err
	}
	for i, l := range x.GetAdminLabels() {
		if !names.ValidAccount(l) {
			return fmt.Errorf("admin_labels %d is not an account name", i)
		}
	}
	return nil
}

func (x *BlockJoinIdentityRequest) Validate() error {
	switch x.GetFrom().(type) {
	case *BlockJoinIdentityRequest_RequestId:
		return CheckID(x.GetRequestId())
	case *BlockJoinIdentityRequest_MethodId:
		return checkMethodID("method_id", x.GetMethodId())
	default:
		return errors.New("from has no member")
	}
}

func (x *BlockJoinIdentityResponse) Validate() error {
	if x.GetBlock() == nil {
		return errors.New("block is missing")
	}
	return x.GetBlock().Validate()
}

func (x *JoinBlock) Validate() error {
	if err := checkMethodID("block_id", x.GetBlockId()); err != nil {
		return err
	}
	if x.GetIdentity() == nil {
		return errors.New("identity is missing")
	}
	if err := x.GetIdentity().Validate(); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	return CheckTime("blocked_at", x.GetBlockedAt())
}

func (*ListJoinBlocksRequest) Validate() error { return nil }

// Validate refuses more than 64 blocks, a block that [JoinBlock.Validate] refuses, and 2 blocks with 1 block_id.
func (x *ListJoinBlocksResponse) Validate() error {
	if n := len(x.GetBlocks()); n > maxJoinBlocks {
		return fmt.Errorf("%d blocks, over the %d limit", n, maxJoinBlocks)
	}
	seen := make(map[string]bool, len(x.GetBlocks()))
	for i, b := range x.GetBlocks() {
		if err := b.Validate(); err != nil {
			return fmt.Errorf("block %d: %w", i, err)
		}
		if seen[b.GetBlockId()] {
			return fmt.Errorf("block %d repeats block_id %s", i, b.GetBlockId())
		}
		seen[b.GetBlockId()] = true
	}
	return nil
}

func (x *LiftJoinBlockRequest) Validate() error { return checkMethodID("block_id", x.GetBlockId()) }

func (*LiftJoinBlockResponse) Validate() error { return nil }

func (x *StartMethodAddRequest) Validate() error {
	if err := checkMethodID("change", x.GetChange()); err != nil {
		return err
	}
	if !names.ValidMethod(x.GetProvider()) {
		return fmt.Errorf("provider %q is not apple, github, google or passkey", x.GetProvider())
	}
	if err := checkCode(x.GetCodeChallenge()); err != nil {
		return fmt.Errorf("code_challenge: %w", err)
	}
	return nil
}

func (x *StartMethodAddResponse) Validate() error {
	if err := checkCode(x.GetRun()); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	return nil
}

func (x *FinishMethodAddRequest) Validate() error {
	if err := checkCode(x.GetRun()); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	return firstError(checkCode(x.GetCode()), checkVerifier(x.GetCodeVerifier()))
}

func (x *FinishMethodAddResponse) Validate() error {
	if x.GetRecord() == nil {
		return errors.New("record is missing")
	}
	return x.GetRecord().Validate()
}

// Validate refuses a provider that is not 1 of the 4 and a set of fields other than the one that its document gives the
// provider, each in its grammar.
func (x *MethodRecord) Validate() error {
	if err := checkAddress(x.GetProvider(), x.Email, x.Login); err != nil {
		return err
	}
	return checkRemoveAttributes(x.GetProvider(), x.Subject, x.Credential, x.KeyHash)
}

// checkRemoveAttributes holds the attributes that a remove of a method names to its kind: a subject for a provider
// identity, and a credential ID and a key hash for a passkey, each in its grammar and on no other kind.
func checkRemoveAttributes(method string, subject, credential, keyHash *string) error {
	if !names.ValidMethod(method) {
		return fmt.Errorf("method %q is not apple, github, google or passkey", method)
	}
	isPasskey := method == names.MethodPasskey
	switch {
	case (subject != nil) == isPasskey:
		return errors.New("subject is set exactly for a provider identity")
	case subject != nil && !names.ValidSubject(method, *subject):
		return errors.New("subject is outside its provider's grammar")
	case (credential != nil) != isPasskey || (keyHash != nil) != isPasskey:
		return errors.New("credential and key_hash are set exactly for a passkey")
	case credential != nil && !names.ValidCredentialID(*credential):
		return errors.New("credential is not a credential ID")
	case keyHash != nil && !names.ValidPreviousHash(*keyHash):
		return errors.New("key_hash is not sha256: and 64 lowercase hex characters")
	}
	return nil
}

func (x *ApplyMethodChangeRequest) Validate() error {
	return commonv1.ValidateSigned(x.GetChange(), maxMethodChangeDoc)
}

func (x *ApplyMethodChangeResponse) Validate() error { return CheckVerdict(x.GetVerdict(), x.Refusal) }

func (*ListMethodChangesRequest) Validate() error { return nil }

// Validate refuses more than 100 changes and a change that [AppliedMethodChange.Validate] refuses.
func (x *ListMethodChangesResponse) Validate() error {
	if n := len(x.GetChanges()); n > maxMethodChanges {
		return fmt.Errorf("%d changes, over the %d limit", n, maxMethodChanges)
	}
	for i, c := range x.GetChanges() {
		if err := c.Validate(); err != nil {
			return fmt.Errorf("change %d: %w", i, err)
		}
	}
	return nil
}

func (x *AppliedMethodChange) Validate() error {
	if err := commonv1.ValidateSigned(x.GetChange(), maxMethodChangeDoc); err != nil {
		return fmt.Errorf("change: %w", err)
	}
	return CheckTime("applied_at", x.GetAppliedAt())
}

func (*ListSignInMethodsRequest) Validate() error { return nil }

// Validate refuses more than 64 methods, a method that [SignInMethod.Validate] refuses, 2 methods with 1 id, and an
// account_created_at outside 1 to 2^53-1.
func (x *ListSignInMethodsResponse) Validate() error {
	if n := len(x.GetMethods()); n > maxSignInMethods {
		return fmt.Errorf("%d methods, over the %d limit", n, maxSignInMethods)
	}
	seen := make(map[string]bool, len(x.GetMethods()))
	for i, m := range x.GetMethods() {
		if err := m.Validate(); err != nil {
			return fmt.Errorf("method %d: %w", i, err)
		}
		if seen[m.GetId()] {
			return fmt.Errorf("method %d repeats id %s", i, m.GetId())
		}
		seen[m.GetId()] = true
	}
	return CheckTime("account_created_at", x.GetAccountCreatedAt())
}

// Validate refuses an id that is not 32 lowercase hex characters, display fields that [checkDisplay] refuses, a synced
// on a method that is no passkey, times outside 1 to 2^53-1, an added_from that is no account name, a this_session that
// is true, and remove attributes that [checkRemoveAttributes] refuses.
func (x *SignInMethod) Validate() error {
	if err := checkMethodID("id", x.GetId()); err != nil {
		return err
	}
	if err := checkDisplay(x.GetKind(), x.Email, x.Login, x.PasskeyLabel); err != nil {
		return err
	}
	switch {
	case x.Synced != nil && x.GetKind() != names.MethodPasskey:
		return errors.New("synced is set on a method that is no passkey")
	case x.AddedFrom != nil && !names.ValidAccount(x.GetAddedFrom()):
		return errors.New("added_from is not an account name")
	case x.GetThisSession():
		return errors.New("this_session is true, which no OwnerService call is")
	}
	if err := CheckTime("added_at", x.GetAddedAt()); err != nil {
		return err
	}
	if x.LastUsedAt != nil {
		if err := CheckTime("last_used_at", x.GetLastUsedAt()); err != nil {
			return err
		}
	}
	return checkRemoveAttributes(x.GetKind(), x.Subject, x.Credential, x.KeyHash)
}

func (x *PostClosureRequest) Validate() error { return checkClosure(x.GetClosure()) }

// checkClosure refuses a closure entry that fails the entry check with the closure's cap, or that holds no signature,
// which no check of a closure could pass.
func checkClosure(closure *commonv1.Entry) error {
	if err := commonv1.ValidateEntry(closure, maxClosureDoc); err != nil {
		return fmt.Errorf("closure: %w", err)
	}
	if len(closure.GetSigs()) == 0 {
		return errors.New("closure holds no signature")
	}
	return nil
}

// Validate refuses a verdict and refusal that disagree, and deleted on a refused upload.
func (x *PostClosureResponse) Validate() error {
	if err := CheckVerdict(x.GetVerdict(), x.Refusal); err != nil {
		return err
	}
	if x.GetDeleted() && x.GetVerdict() == UploadVerdict_UPLOAD_VERDICT_REFUSED {
		return errors.New("deleted is true on a refused upload")
	}
	return nil
}

func (*GetClosureRequest) Validate() error { return nil }

// Validate refuses a closure that is set and fails [checkClosure]. An unset closure passes.
func (x *GetClosureResponse) Validate() error {
	if x.Closure == nil {
		return nil
	}
	return checkClosure(x.GetClosure())
}
